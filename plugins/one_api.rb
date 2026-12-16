##
# One API fingerprint for the asset inventory and vulnerable-component
# matching.
#
# One API (songquanpeng/one-api) is a self-hosted OpenAI-compatible LLM API
# gateway. Its released SPA landing carries the exact product title and the
# shipped `logo.png` icon plus the project's Chinese description meta:
#
#   <title>One API</title>
#   <link rel="icon" href="logo.png"/>
#   <meta name="description" content="OpenAI 接口聚合管理..."/>
#
# The markers come from the released `web/default/public/index.html`. A title
# alone is too generic, so each match requires the title together with one of
# the shipped companion markers. The landing names no application release (the
# script file carries an opaque build hash), so version extraction is a gap;
# the companion CVE-2023-54427 rule reads `version` from `/api/status` itself.
##
Plugin.define do
  name "One API"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies the One API LLM API gateway from its SPA landing: the exact One API title combined with the shipped logo.png icon or the project's description meta tag. The landing carries no application release, so version extraction is a gap."
  website "https://github.com/songquanpeng/one-api"

  matches [
    {
      :search => "body",
      :regexp => /\A(?=.*<title[^>]*>\s*One API\s*<\/title>)(?=.*<link(?=[^>]*\srel=["']icon["'])(?=[^>]*\shref=["'][^"']*logo\.png["'])[^>]*>)/mi,
      :name => "One API title and shipped icon",
    },
    {
      :search => "body",
      :regexp => /\A(?=.*<title[^>]*>\s*One API\s*<\/title>)(?=.*<meta(?=[^>]*\sname=["']description["'])(?=[^>]*\scontent=["'][^"']*OpenAI\s*接口聚合管理)[^>]*>)/mi,
      :name => "One API title and shipped description meta",
    },
  ]
end
