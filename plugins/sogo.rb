##
# SOGo fingerprint for the asset inventory and vulnerable-component matching.
#
# SOGo is the groupware server built on SOPE. Its public login/root page is
# rendered from UIxPageFrame.wox and exposes three stable product markers:
#
#   <title sg-default="SOGo">SOGo</title>
#   <meta name="description" content="SOGo Web Interface" />
#   <meta name="author" content="Inverse inc." />
#   <link href="/SOGo.woa/WebServerResources/css/styles.css?..." ... />
#
# The description, author and a *.woa/WebServerResources/ asset reference are
# all required, so a page that merely mentions SOGo in prose does not match.
# The landing carries no product release, so no version is extracted.
##
sogo_description = /<meta\b[^>]*\bname\s*=\s*["']description["'][^>]*\bcontent\s*=\s*["']SOGo Web Interface["']/i
sogo_description_rev = /<meta\b[^>]*\bcontent\s*=\s*["']SOGo Web Interface["'][^>]*\bname\s*=\s*["']description["']/i
sogo_author = /<meta\b[^>]*\bname\s*=\s*["']author["'][^>]*\bcontent\s*=\s*["']Inverse inc\.["']/i
sogo_author_rev = /<meta\b[^>]*\bcontent\s*=\s*["']Inverse inc\.["'][^>]*\bname\s*=\s*["']author["']/i
sogo_resource = /\/[A-Za-z0-9._~%!$&'()*+,;=:@\/-]{0,160}\.woa\/WebServerResources\//i
sogo_body = /\A(?=.*(?:#{sogo_description.source}|#{sogo_description_rev.source}))(?=.*(?:#{sogo_author.source}|#{sogo_author_rev.source}))(?=.*#{sogo_resource.source})/mi

Plugin.define do
  name "SOGo"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies SOGo, the SOPE-based groupware server, from the shipped description and author meta tags and a *.woa/WebServerResources asset reference."
  website "https://www.sogo.nu"

  matches [
    {
      :search => "body",
      :regexp => sogo_body,
      :name => "SOGo landing markers",
    },
  ]
end
