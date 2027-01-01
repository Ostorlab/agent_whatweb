##
# ImageMagick WebGUI fingerprint for the asset inventory and vulnerable-component
# matching.
#
# ImageMagick WebGUI (PrzemekSkw/imagemagick-webui) serves a Next.js landing at
# `/` whose server-rendered head carries:
#
#   <title>ImageMagick WebGUI</title>
#   <meta name="description" content="Beautiful, powerful image processing in your browser"/>
#   <link rel="manifest" href="/manifest.json"/>
#
# Its FastAPI backend root (`/`) answers a small JSON document naming the API:
#
#   {"name":"ImageMagick WebGUI API","version":"1.0.0","status":"running","docs":"/docs"}
#
# The exact product title with the shipped description and manifest link, or the
# exact backend API root document, identifies the product; a page that merely
# mentions ImageMagick or repeats only the title does not match. Neither the
# landing nor the backend root exposes the product release (the vulnerable
# versions are before 1.1.10 and the companion CVE-2026-163630 check is
# behavioural), so version extraction is a recorded gap.
##
imagemagick_webgui_landing = /\A(?=.*<title>\s*ImageMagick WebGUI\s*<\/title>)(?=.*Beautiful,\s*powerful image processing in your browser)(?=.*(?:rel=["']manifest["'][^>]*href=["']\/manifest\.json["']|href=["']\/manifest\.json["'][^>]*rel=["']manifest["']))/mi
imagemagick_webgui_backend = /\A\s*\{\s*"name"\s*:\s*"ImageMagick WebGUI API"\s*,\s*"version"\s*:\s*"1\.0\.0"\s*,\s*"status"\s*:\s*"running"\s*,\s*"docs"\s*:\s*"\/docs"\s*\}\s*\z/m

Plugin.define do
  name "ImageMagick WebGUI"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies ImageMagick WebGUI, the self-hosted ImageMagick web interface, from its Next.js landing title/description/manifest markers or its FastAPI backend root document. The landing exposes no product release, so version extraction is a gap."
  website "https://github.com/PrzemekSkw/imagemagick-webui"

  matches [
    {
      :search => "body",
      :regexp => imagemagick_webgui_landing,
      :name => "ImageMagick WebGUI frontend landing",
    },
    {
      :search => "body",
      :regexp => imagemagick_webgui_backend,
      :name => "ImageMagick WebGUI backend API root",
    },
  ]
end
