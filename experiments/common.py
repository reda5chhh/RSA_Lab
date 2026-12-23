"""Shared helpers: output folders, CSV writing, figure style."""

import csv
from pathlib import Path

import matplotlib

matplotlib.use("Agg")  # write files, never open a window
import matplotlib.pyplot as plt

ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "data" / "results"
FIGURES = ROOT / "report" / "figures"

# Colour-blind-safe pair, plus neutral inks for text and grid.
BLUE, ORANGE = "#257de0", "#f47230"
INK, MUTED, GRID = "#191919", "#666666", "#e4e4e4"

plt.rcParams.update(
    {
        "figure.figsize": (9, 5.2),
        "figure.dpi": 100,
        "savefig.dpi": 200,
        "font.size": 14,
        "axes.titlesize": 16,
        "axes.titlelocation": "left",
        "axes.titlepad": 14,
        "axes.spines.top": False,
        "axes.spines.right": False,
        "axes.edgecolor": MUTED,
        "axes.labelcolor": INK,
        "axes.grid": True,
        "axes.axisbelow": True,
        "grid.color": GRID,
        "xtick.color": MUTED,
        "ytick.color": MUTED,
        "lines.linewidth": 2,
        "lines.markersize": 8,
        "legend.frameon": False,
    }
)


def save_csv(name: str, rows: list[dict]) -> None:
    """Write rows to data/results/NAME.csv, with the keys of the first as header."""
    RESULTS.mkdir(parents=True, exist_ok=True)
    path = RESULTS / f"{name}.csv"
    with path.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, rows[0].keys(), lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
    print(f"wrote {path.relative_to(ROOT)}")


def save_figure(name: str, figure: plt.Figure) -> None:
    """Write the figure to report/figures/NAME.png."""
    FIGURES.mkdir(parents=True, exist_ok=True)
    path = FIGURES / f"{name}.png"
    figure.savefig(path, bbox_inches="tight")
    plt.close(figure)
    print(f"wrote {path.relative_to(ROOT)}")
