"""
PE Threat Analyser v2.0  —  main.py
Run:  python main.py
"""
import tkinter as tk
from gui.enhanced_gui import EnhancedPEAnalyserGUI

def main():
    root = tk.Tk()
    EnhancedPEAnalyserGUI(root)
    root.mainloop()

if __name__ == "__main__":
    main()
