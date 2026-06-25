# =============================================================================
# FILE: main.py
# PURPOSE: Entry point for the Port Scanner application.
#          This file does ONE thing only — launch the app.
#          All logic lives in core/ and ui/ packages.
#
# HOW TO RUN:
#     python main.py
#
# REQUIRES:
#     pip install -r requirements.txt
# =============================================================================

import sys
from ui.app import PortScannerApp


def main():
    """
    Creates and runs the Port Scanner GUI application.
    mainloop() hands control to tkinter's event loop —
    it stays here until the user closes the window.
    """
    app = PortScannerApp()
    app.mainloop()


# Standard Python guard — ensures main() only runs when THIS file
# is executed directly, not when it's imported by another module.
if __name__ == "__main__":
    main()
