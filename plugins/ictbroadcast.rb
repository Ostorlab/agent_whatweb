##
# ICTBroadcast fingerprint for the asset inventory and vulnerable-component
# matching.
#
# ICTBroadcast (ICT Innovations) serves its login landing with the title
# `ICTBroadcast[User :: Login]` (the `/login.php` page uses the spaced
# `ICT Broadcast[User :: Login]` spelling) and sets a `BROADCAST` session
# cookie on the root response.  The title marker is product-specific; a
# marketing page that merely names the product does not carry the
# `[User :: Login]` suffix.  The companion Asteroid CVE-2026-73689 rule uses
# the same landing marker before probing `response.php`.
##
Plugin.define do
  name "ICTBroadcast"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "ICTBroadcast is a voice, SMS, fax and email broadcasting and contact-centre platform from ICT Innovations."
  website "https://www.ictbroadcast.com/"

  matches [
    {
      :search => "body",
      :regexp => %r{<title>\s*ICT ?Broadcast\[[^\]]*::\s*Login\]\s*</title>}i,
      :name => "ICTBroadcast login title",
    },
  ]
end
