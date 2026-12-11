"""Pacote defensivo para análise de entropia e monitoramento de integridade (FIM)."""

from .fim_entropy import (
    analyze_directory,
    compare_against_baseline,
    create_baseline,
    create_benign_samples,
    file_sha256,
    shannon_entropy,
)

__all__ = [
    "analyze_directory",
    "compare_against_baseline",
    "create_baseline",
    "create_benign_samples",
    "file_sha256",
    "shannon_entropy",
]
