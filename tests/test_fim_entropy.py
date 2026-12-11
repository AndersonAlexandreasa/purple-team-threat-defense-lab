"""Testes unitários para o monitor defensivo de entropia e integridade (FIM)."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from defensive_monitor.fim_entropy import (  # noqa: E402
    analyze_directory,
    compare_against_baseline,
    create_baseline,
    create_benign_samples,
    main,
    shannon_entropy,
)


class TestShannonEntropy(unittest.TestCase):
    def test_empty_and_uniform_bytes(self) -> None:
        self.assertEqual(shannon_entropy(b""), 0.0)
        self.assertEqual(shannon_entropy(b"A" * 1024), 0.0)
        self.assertAlmostEqual(shannon_entropy(bytes(range(256)) * 4), 8.0, places=4)

    def test_benign_samples_entropy_contrast(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lab_dir = Path(tmp)
            create_benign_samples(lab_dir)
            records = {r["relative_path"]: r for r in analyze_directory(lab_dir)}

            self.assertIn("documento_texto_claro.txt", records)
            self.assertIn("log_repetitivo.txt", records)
            self.assertIn("pacote_comprimido.zip", records)

            self.assertFalse(records["documento_texto_claro.txt"]["high_entropy"])
            self.assertFalse(records["log_repetitivo.txt"]["high_entropy"])
            self.assertGreater(
                records["pacote_comprimido.zip"]["entropy"],
                records["documento_texto_claro.txt"]["entropy"],
            )


class TestBaselineAndComparison(unittest.TestCase):
    def test_clean_directory_produces_no_alerts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lab_dir = Path(tmp)
            create_benign_samples(lab_dir)
            baseline = create_baseline(lab_dir)
            report = compare_against_baseline(lab_dir, baseline)

            self.assertEqual(report["summary"]["alert_count"], 0)
            self.assertEqual(report["summary"]["modified"], 0)
            self.assertEqual(report["summary"]["created"], 0)
            self.assertEqual(report["summary"]["deleted"], 0)

    def test_detects_entropy_jump_rename_and_burst(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lab_dir = Path(tmp)
            for idx in range(5):
                (lab_dir / f"doc_{idx}.txt").write_text(
                    "texto previsivel de laboratorio\n" * 30,
                    encoding="utf-8",
                )

            baseline = create_baseline(lab_dir)

            # Simula alteração benigna de alta entropia (ex.: arquivo substituído por dados aleatórios/comprimidos)
            (lab_dir / "doc_0.txt").write_bytes(os.urandom(2048))
            # Simula possível renomeação para extensão diferente com alta entropia
            (lab_dir / "doc_1.txt").unlink()
            (lab_dir / "doc_1.txt.bin").write_bytes(os.urandom(2048))
            # Mais modificações para disparar o alerta de rajada (burst_threshold=4)
            (lab_dir / "doc_2.txt").write_text("alterado", encoding="utf-8")
            (lab_dir / "doc_3.txt").unlink()

            report = compare_against_baseline(lab_dir, baseline, burst_threshold=4)

            self.assertTrue(report["summary"]["burst_detected"])
            self.assertEqual(report["summary"]["modified"], 2)
            self.assertEqual(report["summary"]["deleted"], 2)
            self.assertEqual(report["summary"]["created"], 1)
            self.assertEqual(
                report["possible_renames"],
                [{"from": "doc_1.txt", "to": "doc_1.txt.bin"}],
            )
            self.assertGreaterEqual(report["summary"]["alert_count"], 3)

    def test_cli_workflow_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            samples = root / "samples"
            baseline_file = root / "baseline.json"

            self.assertEqual(main(["init-samples", str(samples)]), 0)
            self.assertEqual(main(["analyze", str(samples)]), 0)
            self.assertEqual(
                main(["baseline", str(samples), "--output", str(baseline_file)]),
                0,
            )
            self.assertEqual(
                main(["check", str(samples), "--baseline", str(baseline_file)]),
                0,
            )

            (samples / "extra.bin").write_bytes(os.urandom(1024))
            self.assertEqual(
                main(["check", str(samples), "--baseline", str(baseline_file)]),
                1,
            )


if __name__ == "__main__":
    unittest.main()
