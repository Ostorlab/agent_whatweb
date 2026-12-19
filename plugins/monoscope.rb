Plugin.define do
  name "Monoscope"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies Monoscope, the logs, traces and metrics observability platform, from the X-Monoscope-Build response header its application serves and the product title on its login page. The landing exposes an opaque built-asset path rather than a release, so version extraction is a gap."
  website "https://monoscope.tech"

  matches [
    {
      :search => "headers[x-monoscope-build]",
      :regexp => /\A\/public\/assets\/web-components\/dist\//i,
      :name => "Monoscope build header",
    },
    {
      :search => "body",
      :regexp => /<title>\s*Log in\s+[—–-]\s+Monoscope\s*<\/title>/i,
      :name => "Monoscope login title",
    },
  ]
end
