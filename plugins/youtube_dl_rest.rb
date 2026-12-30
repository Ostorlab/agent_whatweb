##
# Youtube-dl-REST fingerprint for the asset inventory and vulnerable-component
# matching.
#
# Youtube-dl-REST (develon2015/Youtube-dl-REST) is a small Express front end
# for downloading YouTube and Bilibili videos. Its shipped static landing page
# carries the product's own bundle and handler links:
#
#   <script src="js/libjrt.js"></script>
#   <a onclick="window.download('/y2b/download?website=y2b&amp;v=...')">
#
# Both markers are in static/index.html, so the default one-request WhatWeb
# aggression sees them. The landing exposes no release, so no version is
# extracted; the associated CVE-2026-162577 check is behavioural.
##
youtube_dl_rest_bundle = %q{js/libjrt\.js}
youtube_dl_rest_link = %q{/y2b/download\?website=}
youtube_dl_rest_landing = /\A(?=.*#{youtube_dl_rest_bundle})(?=.*#{youtube_dl_rest_link})/mi

Plugin.define do
  name "Youtube-dl-REST"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies Youtube-dl-REST, the Express front end for downloading YouTube and Bilibili videos, from the js/libjrt.js bundle and the /y2b/download?website= handler links in its shipped landing page. The landing exposes no release, so version extraction is a gap."
  website "https://github.com/develon2015/Youtube-dl-REST"

  matches [
    {
      :search => "body",
      :regexp => youtube_dl_rest_landing,
      :name => "Youtube-dl-REST landing (libjrt bundle and /y2b/download link)",
    },
  ]
end
