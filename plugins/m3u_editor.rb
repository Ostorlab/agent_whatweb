Plugin.define do
  name "m3u editor"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies m3u editor, the self-hosted IPTV playlist and network manager, from its login page: the 'Login - m3u editor' title, the 'm3u editor logo' image and the m3ue/m3u-editor project link. The login page carries no release, so version extraction is a gap; the companion CVE rule reads the unauthenticated network playlist behaviour itself."
  website "https://github.com/m3ue/m3u-editor"

  matches [
    {
      :search => "body",
      :regexp => /\A(?=.*<title[^>]*>\s*Login\s*-\s*m3u editor\s*<\/title>)(?=.*alt\s*=\s*["']m3u editor logo["'])(?=.*https:\/\/github\.com\/m3ue\/m3u-editor)/mi,
      :name => "m3u editor login page",
    },
  ]
end
