##
# MediaMTX fingerprint for the asset inventory and vulnerable-component
# matching.
#
# MediaMTX is an open-source media server for RTSP, RTMP, HLS, WebRTC, SRT and
# MoQ. Every HTTP listener it starts (the Control API, HLS, WebRTC, MoQ) wraps
# its handler in the same internal httpp server, which sets an exact
# `Server: mediamtx` response header on every response, including the generic
# `404 page not found` landing. The header carries no release.
#
# The Asteroid CVE-2026-145670 rule reads `/v3/info` for the release and the
# configuration; this plugin performs no extra request and does not fetch
# `:url` paths. Version extraction from the landing is a recorded gap.
##
Plugin.define do
  name "MediaMTX"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies MediaMTX from the exact Server header its HTTP listeners emit on the landing."
  website "https://mediamtx.org"

  matches [
    {
      :search => "headers[server]",
      :regexp => /^\s*mediamtx\s*$/i,
      :name => "MediaMTX Server header",
    },
  ]
end
