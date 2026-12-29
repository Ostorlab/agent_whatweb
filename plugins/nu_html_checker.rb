##
# Nu Html Checker (vnu) fingerprint for the asset inventory and
# vulnerable-component matching.
#
# The W3C/Validator checker serves a small landing page whose <title> names the
# product and whose <h1 id="title"> heading repeats it. Vulnerable service
# builds also print "Version: <release>" in the footer; 26.12.22 and later do
# not advertise a release there. A page that only mentions the product in prose
# must not match.
##
Plugin.define do
  name "Nu Html Checker"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies the Nu Html Checker (vnu) web service from its landing title and heading, extracting the advertised release when the build prints one."
  website "https://validator.github.io/validator/"

  nu_html_checker_marker = /<title[^>]*>[^<]*Nu Html Checker[^<]*<\/title>.*?<h1[^>]*id=["']title["'][^>]*>(?:(?!<\/h1>).)*Nu Html Checker/im

  matches [
    {
      :search => "body",
      :regexp => nu_html_checker_marker,
      :name => "Nu Html Checker title and heading",
    },
    {
      :version => /#{nu_html_checker_marker.source}.*?<span[^>]*class=["']version["'][^>]*>\s*Version:\s*([0-9][0-9A-Za-z._+-]*)/im,
      :offset => 0,
      :name => "Nu Html Checker advertised version",
    },
  ]
end
