Plugin.define do
  name "OSHMI"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies OSHMI, the open-source Open Substation HMI, from the exact 'OSHMI' title together with the 'OSHMI - Open Substation HMI' description its shipped index.html serves on the deployment root. The landing carries no release, so version extraction is a gap; the companion CVE rule reads the proxy helper behaviour itself."
  website "https://github.com/riclolsen/OSHMI"

  matches [
    {
      :search => "body",
      :regexp => /(?:<title[^>]*>\s*OSHMI\s*<\/title>[\s\S]*?<meta\b(?=[^>]*\bname=["']description["'])(?=[^>]*\bcontent=["']OSHMI\s*-\s*Open\s+Substation\s+HMI["'])[^>]*>|<meta\b(?=[^>]*\bname=["']description["'])(?=[^>]*\bcontent=["']OSHMI\s*-\s*Open\s+Substation\s+HMI["'])[^>]*>[\s\S]*?<title[^>]*>\s*OSHMI\s*<\/title>)/i,
      :name => "OSHMI title and description",
    },
  ]
end
