##
# ComfyUI fingerprint for the asset inventory and vulnerable-component matching.
#
# ComfyUI is the node-graph diffusion front end. Its packaged frontend serves a
# built `index.html` with an exact title and the product's splash loader:
#
#   <title>ComfyUI</title>
#   <div id="splash-loader" role="status" aria-label="Loading ComfyUI">
#     ... <mask id="comfy-mask-splash"> ...
#
# The landing carries no release and no ComfyUI-Manager marker: the Manager is
# a custom node whose routes are only reachable under /manager or
# /v2/manager, which WhatWeb does not fetch at default aggression. The
# Asteroid CVE-2026-156189 rule reads the Manager release route itself.
##
Plugin.define do
  name "ComfyUI"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies ComfyUI from the built frontend's exact title and splash-loader markers. The landing carries no release, so version extraction is not attempted."
  website "https://github.com/comfyanonymous/ComfyUI"

  three_marker_signature = (
    %q{(?=.*<title[^>]*>\s*ComfyUI\s*<\/title>)} +
    %q{(?=.*id=["']splash-loader["'])} +
    %q{(?=.*aria-label=["']Loading ComfyUI["'])}
  )

  matches [
    {
      :search => "body",
      :regexp => /\A#{three_marker_signature}/mi,
      :name => "ComfyUI title, splash loader and Loading ComfyUI label",
    },
  ]
end
