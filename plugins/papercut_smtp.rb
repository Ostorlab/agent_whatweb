##
# Papercut SMTP fingerprint for the asset inventory and vulnerable-component
# matching.
#
# The shipped 8.x landing is a small Angular shell:
#
#   <!doctype html>
#   <html lang="en">
#   <head>
#     <meta charset="utf-8">
#     <title>Papercut SMTP</title>
#   ...
#   <body>
#     <app-root></app-root>
#
# The older 7.x product serves a different AngularJS landing whose title is
# only "Papercut"; requiring the "Papercut SMTP" title together with the
# <app-root> element keeps that pre-rules-API product out of this fingerprint.
# The landing does not expose a release, so no version is inferred.
##
papercut_smtp_landing = /(?:<title[^>]*>\s*Papercut\s+SMTP\s*<\/title>.{0,16384}?<app-root\b)|(?:<app-root\b.{0,16384}?<title[^>]*>\s*Papercut\s+SMTP\s*<\/title>)/im

Plugin.define do
  name "Papercut-SMTP"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies Papercut SMTP from its shipped 'Papercut SMTP' landing title and Angular <app-root> shell. The landing does not expose a release."
  website "https://github.com/ChangemakerStudios/Papercut-SMTP"

  matches [
    {
      :search => "body",
      :regexp => papercut_smtp_landing,
      :name => "Papercut SMTP landing",
    },
  ]
end
