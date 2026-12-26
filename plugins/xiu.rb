Plugin.define do
  name "Xiu"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies Xiu, the open-source live media server, from the exact usage document its pre-0.15.0 HTTP management API serves on the root path. The document names the v1 query, kick and relay routes, which the 0.15.0 rewrite removes; the landing carries no release, so version extraction is a gap and the companion CVE rule reads /api/query_whole_streams behaviour itself."
  website "https://github.com/harlanc/xiu"

  matches [
    {
      :search => "body",
      :regexp => /\AUsage of xiu http api:\s*\.\/api\/query_whole_streams\(get\)[^\n]*\n\s*\.\/api\/query_stream\(post\)[^\n]*\n\s*\.\/api\/kick_off_client\(post\)/m,
      :name => "Xiu v1 HTTP management API usage document",
    },
  ]
end
