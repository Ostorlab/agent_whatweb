# Behavioral check for the FacturaScripts plugin's product markers.
#
# Usage: ruby plugin_facturascripts_check.rb <plugins directory>
# Exits 1 if a genuine FacturaScripts landing does not match, or a lookalike does.

class Plugin
  @plugins = []
  ALLOWED = %i[name authors version description website dorks matches passive aggressive].freeze

  class << self
    attr_reader :plugins

    def define(&block)
      plugin = new
      plugin.instance_eval(&block)
      @plugins << plugin
    end
  end

  ALLOWED.each do |attribute|
    define_method(attribute) do |value = nil|
      instance_variable_set("@#{attribute}", value) unless value.nil?
      instance_variable_get("@#{attribute}")
    end
  end

  def matches(value = nil)
    @matches = value unless value.nil?
    @matches || []
  end

  def method_missing(name, *_args, &_block)
    raise NoMethodError, "unknown WhatWeb Plugin DSL attribute: #{name}"
  end

  def respond_to_missing?(name, _include_private = false)
    ALLOWED.include?(name)
  end
end

INSTALLER = <<~HTML
  <!DOCTYPE html>
  <html lang="en"><head>
  <title>Installer</title>
  <meta name="generator" content="FacturaScripts"/>
  </head><body>
  <a class="navbar-brand" href="">
    <img src="Core/Assets/Images/logo.png" alt="FacturaScripts"/>
    FacturaScripts 2026.1
  </a>
  </body></html>
HTML

LOGIN = <<~HTML
  <!DOCTYPE html>
  <html lang="en"><head>
  <title>Login</title>
  <meta name="generator" content="FacturaScripts" />
  </head><body>
  <p>FacturaScripts es un software libre de contabilidad, facturación y CRM.</p>
  </body></html>
HTML

VERSION_ONLY = <<~HTML
  <!DOCTYPE html><html><head><title>Docs</title></head>
  <body>FacturaScripts 2026.1 release notes</body></html>
HTML

GENERIC = <<~HTML
  <!DOCTYPE html><html><head>
  <meta name="generator" content="WordPress 7.1"/>
  </head><body>FacturaScripts 2026.1</body></html>
HTML

REVERSED_ATTRS = <<~HTML
  <!DOCTYPE html>
  <html lang="en"><head>
  <meta content="FacturaScripts" name="generator"/>
  </head><body>FacturaScripts 2026.1</body></html>
HTML

OTHER_GENERATOR = <<~HTML
  <!DOCTYPE html><html><head>
  <meta name="generator" content="FacturaScripts Community Fork"/>
  </head><body>FacturaScripts 2026.1</body></html>
HTML

OTHER_PRODUCT = "<!DOCTYPE html><html><head><title>Other accounting tool</title></head><body>Sign in</body></html>"

plugins_directory = ARGV[0] or abort "usage: ruby plugin_facturascripts_check.rb <plugins directory>"
load File.join(plugins_directory, "facturascripts.rb")

plugin = Plugin.plugins.fetch(0)
meta_match = plugin.matches.find { |match| match[:search] == "body" && match[:version].nil? }
version_match = plugin.matches.find { |match| !match[:version].nil? }
abort "expected a product match and a version match" if meta_match.nil? || version_match.nil?

meta_regexp = Regexp.new(meta_match[:regexp])
version_regexp = Regexp.new(version_match[:regexp])
release_regexp = Regexp.new(version_match[:version])

def version_for(body, version_regexp, release_regexp)
  match = body.match(version_regexp)
  return nil if match.nil?

  release = match[0].match(release_regexp)
  release.nil? ? nil : release[1]
end

cases = {
  "installer 2026.1" => [INSTALLER, true, "2026.1"],
  "login without release" => [LOGIN, true, nil],
  "release string without the generator meta" => [VERSION_ONLY, false, nil],
  "generic generator with a FacturaScripts mention" => [GENERIC, false, nil],
  "lookalike generator with a FacturaScripts prefix" => [OTHER_GENERATOR, false, nil],
  "reversed generator attributes" => [REVERSED_ATTRS, true, "2026.1"],
  "other product" => [OTHER_PRODUCT, false, nil],
}

failures = cases.filter_map do |name, (body, expected_meta, expected_version)|
  actual_meta = !body.scan(meta_regexp).empty?
  actual_version = version_for(body, version_regexp, release_regexp)
  problems = []
  problems << "meta expected #{expected_meta}, got #{actual_meta}" if actual_meta != expected_meta
  problems << "version expected #{expected_version.inspect}, got #{actual_version.inspect}" if actual_version != expected_version
  "#{name}: #{problems.join('; ')}" unless problems.empty?
end

if failures.empty?
  puts "plugin_facturascripts_check: all #{cases.length} cases passed"
else
  warn failures.join("\n")
  exit 1
end
