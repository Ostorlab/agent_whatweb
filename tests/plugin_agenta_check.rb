# Behavioral check for the Agenta landing markers.
#
# Usage: ruby plugin_agenta_check.rb <plugins directory>
# Exits 1 if a genuine Agenta landing does not match or a lookalike matches.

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

  def respond_to_missing?(_name, _include_private = false)
    ALLOWED.include?(_name)
  end
end

# Mirrors web/mobile/src/pages/_document.tsx and _app.tsx at v0.133.1.
PRODUCT_LANDING = <<~HTML
  <!doctype html><html lang="en"><head>
    <meta property="og:type" content="website" />
    <meta property="og:site_name" content="Agenta" />
    <meta property="og:title" content="Agenta" />
    <title>Agenta</title>
  </head><body><div id="__next"></div><script src="/m/__env.js"></script></body></html>
HTML

PRODUCT_FIXED_LANDING = <<~HTML
  <!doctype html><html lang="en"><head>
    <meta property="og:site_name" content="Agenta" />
    <title>Agenta</title>
  </head><body><div id="__next"></div></body></html>
HTML

TITLE_ONLY = <<~HTML
  <!doctype html><html><head><title>Agenta</title></head>
  <body><h1>Agenta documentation</h1><p>Learn about the agent platform.</p></body></html>
HTML

OG_ONLY = <<~HTML
  <!doctype html><html><head>
    <meta property="og:site_name" content="Agenta" />
    <title>Acme Console</title>
  </head><body><h1>Acme</h1></body></html>
HTML

DOCS_TITLE = <<~HTML
  <!doctype html><html><head><title>Agenta Docs</title></head>
  <body><p>Agenta documentation and guides.</p></body></html>
HTML

OTHER_PRODUCT = <<~HTML
  <!doctype html><html><head>
    <meta property="og:site_name" content="Acme" />
    <title>Acme Console</title>
  </head><body><h1>Acme</h1></body></html>
HTML

AGENTA_TITLE_ACME_OG = <<~HTML
  <!doctype html><html><head>
    <meta property="og:site_name" content="Acme" />
    <title>Agenta</title>
  </head><body><h1>Agenta</h1></body></html>
HTML

DOCS_TITLE_AGENTA_OG = <<~HTML
  <!doctype html><html><head>
    <meta property="og:site_name" content="Agenta" />
    <title>Agenta Docs</title>
  </head><body><h1>Agenta documentation</h1></body></html>
HTML

plugins_directory = ARGV[0] or abort "usage: ruby plugin_agenta_check.rb <plugins directory>"
load File.join(plugins_directory, "agenta.rb")

plugin = Plugin.plugins.fetch(0)
abort "expected plugin name Agenta" unless plugin.name == "Agenta"
abort "expected website https://agenta.ai" unless plugin.website == "https://agenta.ai"

match = plugin.matches.fetch(0)
abort "expected :search => body" unless match[:search] == "body"
regexp = Regexp.new(match[:regexp])

cases = {
  "Agenta landing" => [PRODUCT_LANDING, true],
  "Agenta fixed landing" => [PRODUCT_FIXED_LANDING, true],
  "title-only page" => [TITLE_ONLY, false],
  "og-only page" => [OG_ONLY, false],
  "docs title page" => [DOCS_TITLE, false],
  "other product" => [OTHER_PRODUCT, false],
  "Agenta title with Acme og:site_name" => [AGENTA_TITLE_ACME_OG, false],
  "Agenta Docs title with Agenta og:site_name" => [DOCS_TITLE_AGENTA_OG, false],
}

failures = cases.filter_map do |name, (body, expected)|
  actual = !body.match(regexp).nil?
  "#{name}: expected #{expected}, got #{actual}" if actual != expected
end

if failures.empty?
  puts "plugin_agenta_check: all #{cases.length} cases passed"
else
  warn failures.join("\n")
  exit 1
end

# Exercise the installed WhatWeb runtime when integration checks are enabled.
if ENV.key?("WHATWEB_BINARY")
  require_relative "whatweb_runtime_check"
  check_whatweb_runtime("Agenta", "agenta.rb", cases, plugins_directory)
end
