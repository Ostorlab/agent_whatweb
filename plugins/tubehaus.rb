##
# TubeHaus fingerprint for the asset inventory and vulnerable-component
# matching.
#
# TubeHaus is an open-source YouTube front end. Its web app landing carries the
# shipped bundle paths and the product name:
#
#   <title>튜브하우스</title>
#   <script>...document.title="TubeHaus"...</script>
#   <link rel="manifest" href="/y/manifest.webmanifest" ...>
#   <link rel="stylesheet" href="/y/app.css?v=2.10.0">
#
# The `/y/` manifest and stylesheet references plus the product name are all
# required, so a generic Korean media page or an Invidious instance does not
# match. The web image build replaces `__V__` in the asset query with the
# release, so the version is read from `/y/app.css?v=`; a `dev` build or a
# landing without the replaced placeholder is still identified without a
# version.
##
tubehaus_manifest = %q{/y/manifest\.webmanifest}
tubehaus_asset = %q{/y/(?:app|spatial)\.css\?v=}
tubehaus_name = %q{(?:document\.title\s*=\s*["']TubeHaus["']|TubeHausTV|TubeHaus\s+v[0-9])}
tubehaus_landing = /\A(?=.*#{tubehaus_manifest})(?=.*#{tubehaus_asset})(?=.*#{tubehaus_name})/mi
tubehaus_release = /\A(?=.*#{tubehaus_manifest})(?=.*#{tubehaus_name})(?=.*\/y\/app\.css\?v=([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}))/mi

Plugin.define do
  name "TubeHaus"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies TubeHaus, the open-source YouTube front end, from the shipped /y/ web-app bundle references and product name and reads the release from the app.css asset query."
  website "https://github.com/biolend83/tubehaus"

  matches [
    {
      :search => "body",
      :regexp => tubehaus_landing,
      :name => "TubeHaus web-app landing",
    },
    {
      :search => "body",
      :version => tubehaus_release,
      :name => "TubeHaus release (app.css)",
    },
  ]
end
