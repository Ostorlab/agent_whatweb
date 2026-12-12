Plugin.define do
  name "MapServer"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies the MapServer open-source GIS web mapping engine from its CGI error page. The landing error names the product; the release is not extracted here."
  website "https://mapserver.org/"

  matches [
    {
      :name => "MapServer CGI error title",
      :regexp => /<TITLE>\s*MapServer Message\s*<\/TITLE>/i,
    },
    {
      :name => "msCGILoadMap error",
      :text => "msCGILoadMap(): Web application error",
    },
    {
      :name => "loadParams error",
      :text => "loadParams(): Web application error",
    },
  ]
end
