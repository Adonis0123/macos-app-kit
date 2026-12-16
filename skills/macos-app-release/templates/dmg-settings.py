import json

format = "UDZO"
filesystem = "HFS+"
files = [defines["app"]]
if defines.get("guide"):
    files.append(defines["guide"])
symlinks = {"Applications": "/Applications"}
icon = defines["icon"]
background = defines["background"]
w = int(defines.get("window_width", 640))
h = int(defines.get("window_height", 544))
window_rect = ((160, 180), (w, h))
icon_locations = json.loads(defines["icon_locations"])
icon_size = int(defines.get("icon_size", 96))
text_size = int(defines.get("text_size", 13))
