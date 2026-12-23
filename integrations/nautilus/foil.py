# Written by Foil (foil --integrate); foil --integrate remove takes it away.
#
# "Scan With Foil" in the right-click menu of Files (Nautilus). It starts
# Foil on what is selected and does nothing else: Foil scans the files and
# folders and tells how it went in a desktop notification.
from gi.repository import GLib, GObject, Nautilus

FOIL = "@FOIL@"


class FoilMenu(GObject.GObject, Nautilus.MenuProvider):
    def scan(self, _item, paths):
        # Started on its own, not as a child Files has to wait for.
        try:
            GLib.spawn_async(
                [FOIL, "--menu"] + paths,
                flags=GLib.SpawnFlags.STDOUT_TO_DEV_NULL
                | GLib.SpawnFlags.STDERR_TO_DEV_NULL,
            )
        except GLib.Error:
            pass

    # Files 43 and later hands over the selection alone, earlier ones the
    # window first: the selection is the last either way.
    def get_file_items(self, *args):
        paths = [item.get_location().get_path() for item in args[-1]]
        if not paths or None in paths:
            # Nothing is selected, or something that is not on this computer.
            return []
        entry = Nautilus.MenuItem(
            name="Foil::scan",
            label="Scan With Foil",
            tip="Check what is selected for viruses",
        )
        entry.connect("activate", self.scan, paths)
        return [entry]
