#!/usr/bin/env python3
import tkinter as tk

from scanner.network_scanner import obtener_redes_enrutadas, obtener_subred_local
from ui.matrix_window import MatrixApp


def main() -> None:
    redes = obtener_redes_enrutadas()
    if not redes:
        redes = [obtener_subred_local()]
    root = tk.Tk()
    MatrixApp(root, redes)
    root.mainloop()


if __name__ == "__main__":
    main()
