Plugin.define do
  name "sabre/dav"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies sabre/dav, the WebDAV/CalDAV/CardDAV library, from the X-Sabre-Version response header it emits on successful responses. The header carries the library release (for example 4.7.1), so the plugin extracts it; the browser page title is a secondary marker and the default Basic authentication realm identifies an auth-protected DAV endpoint that rejects the request before the version header."
  website "https://sabre.io/dav/"

  matches [
    {
      :search => "headers[x-sabre-version]",
      :regexp => /^(\d+(?:\.\d+){1,3})/,
      :version => /^(\d+(?:\.\d+){1,3})/,
      :name => "sabre/dav version header",
    },
    {
      :search => "body",
      :regexp => /<title>[^<]*sabre\/dav\s+(\d+(?:\.\d+){1,3})<\/title>/i,
      :version => /<title>[^<]*sabre\/dav\s+(\d+(?:\.\d+){1,3})<\/title>/i,
      :name => "sabre/dav browser page title",
    },
    {
      :search => "headers[www-authenticate]",
      :regexp => /^Basic\s+realm="sabre\/dav"/i,
      :name => "sabre/dav authentication realm",
    },
  ]
end
