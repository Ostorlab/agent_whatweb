# Shared product markers. The generator meta is emitted by both the installer
# and the login page; the release is emitted by the installer navbar. WhatWeb
# compiles the :version regex as the matcher, so the release pattern repeats the
# generator lookahead to require the product marker in the same body.
FACTURASCRIPTS_GENERATOR_META = /<meta(?=[^>]*name=["']generator["'])[^>]*content=["']FacturaScripts["']/i
FACTURASCRIPTS_RELEASE = /FacturaScripts\s+(\d{4}\.\d+(?:\.\d+)?)/i
FACTURASCRIPTS_INSTALLER_RELEASE = /\A(?=.*#{FACTURASCRIPTS_GENERATOR_META.source}).*?#{FACTURASCRIPTS_RELEASE.source}/mi

Plugin.define do
  name "FacturaScripts"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies FacturaScripts, the open-source accounting, invoicing and CRM application, from the generator meta tag that both its installer and login pages carry. The installer navbar also exposes the release, which is extracted when present; an installed login page carries no release, so version extraction is a recorded gap for those deployments."
  website "https://facturascripts.com"

  matches [
    {
      :search => "body",
      :regexp => FACTURASCRIPTS_GENERATOR_META,
      :name => "FacturaScripts generator meta",
    },
    {
      :search => "body",
      :regexp => FACTURASCRIPTS_INSTALLER_RELEASE,
      :version => FACTURASCRIPTS_INSTALLER_RELEASE,
      :name => "FacturaScripts release",
    },
  ]
end
