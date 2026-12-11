"""Monitor defensivo de integridade de arquivos (FIM) e entropia de Shannon.

Ferramenta estritamente educacional para laboratório Blue Team:
- Calcula hashes SHA-256 e entropia de Shannon (0.0 a 8.0 bits/byte);
- Gera amostras benignas (.txt e .zip) para demonstrar falsos positivos naturais;
- Compara um diretório com uma baseline prévia para identificar modificações,
  saltos abruptos de entropia e rajadas de alteração típicas de comportamentos anômalos.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import zipfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_HIGH_ENTROPY_THRESHOLD = 7.2
DEFAULT_ENTROPY_JUMP_THRESHOLD = 1.5
DEFAULT_BURST_THRESHOLD = 5
MAX_ENTROPY_SAMPLE_BYTES = 1024 * 1024  # 1 MiB para leitura eficiente em arquivos grandes


def shannon_entropy(data: bytes) -> float:
    """Calcula a entropia de Shannon em bits por byte (0.0 a 8.0)."""
    if not data:
        return 0.0

    length = len(data)
    counts = Counter(data)
    entropy = 0.0
    for count in counts.values():
        probability = count / length
        entropy -= probability * math.log2(probability)
    return round(entropy, 4)


def file_sha256(path: Path, chunk_size: int = 65536) -> str:
    """Calcula o hash SHA-256 de um arquivo em blocos."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(chunk_size):
            digest.update(chunk)
    return digest.hexdigest()


def file_entropy(path: Path, max_bytes: int = MAX_ENTROPY_SAMPLE_BYTES) -> float:
    """Lê até ``max_bytes`` de um arquivo e retorna sua entropia de Shannon."""
    with path.open("rb") as handle:
        sample = handle.read(max_bytes)
    return shannon_entropy(sample)


def _iter_regular_files(target_dir: Path) -> list[Path]:
    """Lista arquivos regulares de forma determinística, ignorando diretórios ocultos."""
    files: list[Path] = []
    for item in sorted(target_dir.rglob("*")):
        if not item.is_file():
            continue
        rel_parts = item.relative_to(target_dir).parts
        if any(part.startswith(".") for part in rel_parts):
            continue
        files.append(item)
    return files


def analyze_directory(
    target_dir: Path,
    high_entropy_threshold: float = DEFAULT_HIGH_ENTROPY_THRESHOLD,
) -> list[dict[str, Any]]:
    """Inspeciona arquivos de um diretório e retorna métricas de tamanho, hash e entropia."""
    root = target_dir.resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"Diretório não encontrado: {root}")

    results: list[dict[str, Any]] = []
    for file_path in _iter_regular_files(root):
        stat = file_path.stat()
        entropy = file_entropy(file_path)
        results.append(
            {
                "relative_path": file_path.relative_to(root).as_posix(),
                "size_bytes": stat.st_size,
                "sha256": file_sha256(file_path),
                "entropy": entropy,
                "high_entropy": entropy >= high_entropy_threshold,
            }
        )
    return results


def create_baseline(
    target_dir: Path,
    high_entropy_threshold: float = DEFAULT_HIGH_ENTROPY_THRESHOLD,
) -> dict[str, Any]:
    """Cria um snapshot de baseline com hashes e entropia dos arquivos monitorados."""
    root = target_dir.resolve()
    records = analyze_directory(root, high_entropy_threshold=high_entropy_threshold)
    files_map = {entry["relative_path"]: entry for entry in records}
    return {
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "target_dir": str(root),
        "high_entropy_threshold": high_entropy_threshold,
        "file_count": len(files_map),
        "files": files_map,
    }


def compare_against_baseline(
    target_dir: Path,
    baseline: dict[str, Any],
    *,
    high_entropy_threshold: float = DEFAULT_HIGH_ENTROPY_THRESHOLD,
    entropy_jump_threshold: float = DEFAULT_ENTROPY_JUMP_THRESHOLD,
    burst_threshold: int = DEFAULT_BURST_THRESHOLD,
) -> dict[str, Any]:
    """Compara o estado atual do diretório com a baseline e sinaliza anomalias."""
    root = target_dir.resolve()
    current_records = analyze_directory(root, high_entropy_threshold=high_entropy_threshold)
    current_map = {entry["relative_path"]: entry for entry in current_records}
    previous_map: dict[str, dict[str, Any]] = baseline.get("files", {})

    created: list[dict[str, Any]] = []
    deleted: list[dict[str, Any]] = []
    modified: list[dict[str, Any]] = []
    alerts: list[str] = []

    for rel_path, curr in current_map.items():
        if rel_path not in previous_map:
            created.append(curr)
            if curr["high_entropy"]:
                alerts.append(
                    f"Novo arquivo com alta entropia ({curr['entropy']}): {rel_path}"
                )
            continue

        prev = previous_map[rel_path]
        if curr["sha256"] != prev["sha256"]:
            delta_entropy = round(curr["entropy"] - prev["entropy"], 4)
            is_entropy_jump = (
                delta_entropy >= entropy_jump_threshold
                and curr["entropy"] >= high_entropy_threshold
            )
            modified.append(
                {
                    "relative_path": rel_path,
                    "previous_sha256": prev["sha256"],
                    "current_sha256": curr["sha256"],
                    "previous_entropy": prev["entropy"],
                    "current_entropy": curr["entropy"],
                    "entropy_delta": delta_entropy,
                    "suspicious_entropy_jump": is_entropy_jump,
                }
            )
            if is_entropy_jump:
                alerts.append(
                    f"Salto suspeito de entropia (+{delta_entropy} -> {curr['entropy']}): {rel_path}"
                )

    for rel_path, prev in previous_map.items():
        if rel_path not in current_map:
            deleted.append(prev)

    # Correlaciona possíveis renomeações (remoção + criação com mesmo prefixo)
    possible_renames: list[dict[str, str]] = []
    deleted_names = {entry["relative_path"] for entry in deleted}
    for new_entry in created:
        new_rel = new_entry["relative_path"]
        for old_rel in sorted(deleted_names):
            if new_rel.startswith(old_rel) or Path(new_rel).stem == Path(old_rel).stem:
                possible_renames.append({"from": old_rel, "to": new_rel})
                if new_entry["high_entropy"]:
                    alerts.append(
                        f"Possível renomeação com alta entropia: {old_rel} -> {new_rel}"
                    )
                break

    total_events = len(created) + len(deleted) + len(modified)
    burst_detected = total_events >= burst_threshold
    if burst_detected:
        alerts.append(
            f"Rajada de alterações detectada ({total_events} eventos >= limite {burst_threshold})."
        )

    return {
        "checked_at_utc": datetime.now(timezone.utc).isoformat(),
        "summary": {
            "created": len(created),
            "deleted": len(deleted),
            "modified": len(modified),
            "possible_renames": len(possible_renames),
            "burst_detected": burst_detected,
            "alert_count": len(alerts),
        },
        "alerts": alerts,
        "created": created,
        "deleted": deleted,
        "modified": modified,
        "possible_renames": possible_renames,
    }


def create_benign_samples(output_dir: Path) -> list[Path]:
    """Gera arquivos benignos de laboratório (.txt e .zip) para estudo de entropia."""
    output_dir.mkdir(parents=True, exist_ok=True)
    text_sample = output_dir / "documento_texto_claro.txt"
    repeated_sample = output_dir / "log_repetitivo.txt"
    zip_sample = output_dir / "pacote_comprimido.zip"

    text_content = (
        "Relatório de auditoria defensiva em laboratório isolado.\n"
        "A análise de entropia ajuda a diferenciar texto claro de dados comprimidos.\n"
    ) * 40
    text_sample.write_text(text_content, encoding="utf-8")

    repeated_sample.write_text("INFO evento_benigno=ok status=200\n" * 120, encoding="utf-8")

    with zipfile.ZipFile(zip_sample, mode="w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.write(text_sample, arcname=text_sample.name)
        archive.write(repeated_sample, arcname=repeated_sample.name)

    return [text_sample, repeated_sample, zip_sample]


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Monitor defensivo de integridade (FIM) e entropia de Shannon."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    p_samples = subparsers.add_parser(
        "init-samples",
        help="Cria amostras benignas (.txt e .zip) para experimento de entropia.",
    )
    p_samples.add_argument("target_dir", type=Path, help="Diretório de saída das amostras.")

    p_analyze = subparsers.add_parser(
        "analyze",
        help="Calcula SHA-256 e entropia de Shannon dos arquivos em um diretório.",
    )
    p_analyze.add_argument("target_dir", type=Path, help="Diretório a ser analisado.")
    p_analyze.add_argument(
        "--threshold",
        type=float,
        default=DEFAULT_HIGH_ENTROPY_THRESHOLD,
        help="Limite de alta entropia (padrão: 7.2).",
    )

    p_baseline = subparsers.add_parser(
        "baseline",
        help="Gera arquivo JSON de baseline para monitoramento de integridade.",
    )
    p_baseline.add_argument("target_dir", type=Path, help="Diretório monitorado.")
    p_baseline.add_argument(
        "--output",
        type=Path,
        required=True,
        help="Caminho do arquivo JSON da baseline.",
    )

    p_check = subparsers.add_parser(
        "check",
        help="Compara um diretório contra uma baseline JSON existente.",
    )
    p_check.add_argument("target_dir", type=Path, help="Diretório monitorado.")
    p_check.add_argument(
        "--baseline",
        type=Path,
        required=True,
        help="Caminho do arquivo JSON da baseline.",
    )
    p_check.add_argument(
        "--burst-threshold",
        type=int,
        default=DEFAULT_BURST_THRESHOLD,
        help="Quantidade de eventos para alertar rajada (padrão: 5).",
    )

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "init-samples":
        created = create_benign_samples(args.target_dir)
        for path in created:
            print(f"[AMOSTRA] {path}")
        return 0

    if args.command == "analyze":
        records = analyze_directory(args.target_dir, high_entropy_threshold=args.threshold)
        print(json.dumps(records, indent=2, ensure_ascii=False))
        return 0

    if args.command == "baseline":
        data = create_baseline(args.target_dir)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"[BASELINE] Salva em {args.output} ({data['file_count']} arquivos)")
        return 0

    if args.command == "check":
        baseline_data = json.loads(args.baseline.read_text(encoding="utf-8"))
        report = compare_against_baseline(
            args.target_dir,
            baseline_data,
            burst_threshold=args.burst_threshold,
        )
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 1 if report["alerts"] else 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
