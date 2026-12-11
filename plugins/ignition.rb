##
# Ignition Gateway fingerprint for the asset inventory and vulnerable-component
# matching.
#
# Inductive Automation Ignition Gateway serves a React web UI whose landing
# document carries a SystemJS import map. The map always loads the
# @inductiveautomation/ignition-web-ui package from IgnitionWebUi.js; the page
# title is customisable, so the asset and import-map names are the stable
# markers. When the Cirrus Link MQTT modules are installed the same map lists
# com.cirruslink.mqtt.* (for example
# com.cirruslink.mqtt.engine.gateway -> /res/mqtt-engine/engineModule.js), so
# the plugin records that module too.
#
# The landing carries no release, so version extraction is a gap; the
# companion CVE-2026-129747 rule probes the embedded H2 server behaviour.
##
Plugin.define do
  name "Ignition Gateway"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies Inductive Automation Ignition Gateway from the web UI import map and its IgnitionWebUi.js asset, and records the Cirrus Link MQTT module import when present. The landing carries no release, so version extraction is a gap."
  website "https://inductiveautomation.com/"

  matches [
    {
      :search => "body",
      :regexp => /\A(?=.*@inductiveautomation\/ignition-web-ui)(?=.*IgnitionWebUi\.js)/mi,
      :name => "Ignition web UI import map",
    },
    {
      :search => "body",
      :regexp => /"com\.cirruslink\.mqtt[^"]*"\s*:\s*"\/res\/mqtt-engine\/[^"]+"/,
      :name => "Cirrus Link MQTT module import",
    },
  ]
end
