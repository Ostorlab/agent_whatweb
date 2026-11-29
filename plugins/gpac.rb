Plugin.define do
  name "GPAC"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies GPAC, the open-source multimedia framework, from the Server header its httpout HTTP filter emits. The header carries the release (for example 'GPAC 26.02'), so the plugin extracts it; the header is absent when the deployment configures a custom user_agent."
  website "https://gpac.io"

  matches [
    {
      :search => "headers[server]",
      :version => /GPAC[\/ ](\d+(?:\.\d+){1,2})\b/i,
      :name => "GPAC Server header release",
    },
  ]
end
