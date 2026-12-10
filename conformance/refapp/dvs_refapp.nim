## `dvs-refapp` — the reference backend served over JSON lines on stdio.
##
##   dvs-refapp [--defect=stale-read|off-by-one|early-sync|read-side-effect]
##              [--without=CAPABILITY,…]   withhold capabilities
##              [--held]   asynchronous work waits for the scenario's wait, not for time

import std/[os, strutils]

import demo_video_script/[backend, jsonlines]
import ./refapp_backend

when isMainModule:
  var defect = dfNone
  var without: seq[string]
  var held = false
  for a in commandLineParams():
    if a.startsWith("--defect="): defect = parseEnum[PlantedDefect](a[9 .. ^1])
    elif a.startsWith("--without="): without.add a[10 .. ^1].split(',')
    elif a == "--held": held = true
    else:
      stderr.writeLine "usage: dvs-refapp [--defect=stale-read|off-by-one|early-sync|read-side-effect]" &
        " [--without=CAPABILITY,…] [--held]"
      quit 64
  serveJsonLines(newRefappBackend(defect, without, held = held))
