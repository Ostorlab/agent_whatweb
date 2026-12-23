##
# Gitea fingerprint for the asset inventory and vulnerable-component matching.
#
# Gitea (go-gitea/gitea) is a self-hosted Git service. Its shipped landing page
# carries the exact author meta `Gitea - Git with a cup of tea` and, in the
# page footer, the vendor line `Powered by Gitea` followed by the running
# release (`Version: 28.4.0`). Requiring both markers keeps a blog post or
# another product that merely mentions Gitea out of the match, and keeps a
# Forgejo/Gogs fork that reuses the author meta but says `Powered by Forgejo`
# or `Powered by Gogs` out as well. The version is read only from the footer's
# authoritative `Version:` value, so a release is never inferred.
##
Plugin.define do
  name "Gitea"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies Gitea, the self-hosted Git service, from its landing page author metadata and vendor footer, and extracts the release from the footer Version value."
  website "https://gitea.com"

  passive do
    m = []

    if @body =~ /<meta\s+(?=[^>]*\bname=["']author["'])(?=[^>]*\bcontent=["']Gitea - Git with a cup of tea["'])[^>]*>/i &&
       @body =~ /Powered by\s*Gitea/i
      m << { :name => "Gitea author meta and vendor footer" }

      if @body =~ /Powered by\s*Gitea\s*(?:<[^>]+>\s*){0,6}Version:\s*(?:<[^>]+>\s*)*([0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z._-]+)?)/i
        m << { :name => "Gitea footer version", :version => $1 }
      end
    end

    m
  end
end
