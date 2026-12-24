# Behavioral check for the Platypush plugin's landing markers.
#
# Usage: ruby plugin_platypush_check.rb <plugins directory>
# Exits 1 if a genuine Platypush landing does not match or a lookalike matches.

class Plugin
  @plugins = []

  class << self
    attr_reader :plugins

    def define(&block)
      plugin = new
      plugin.instance_eval(&block)
      @plugins << plugin
    end
  end

  def name(value = nil)
    @name = value unless value.nil?
    @name
  end

  def matches(value = nil)
    @matches = value unless value.nil?
    @matches || []
  end

  def method_missing(*_args, &_block)
    nil
  end

  def respond_to_missing?(*_args)
    true
  end
end

plugins_directory = ARGV[0] or abort "usage: ruby plugin_platypush_check.rb <plugins directory>"
load File.join(plugins_directory, "platypush.rb")
plugin = Plugin.plugins.last

body_patterns = plugin.matches
                      .select { |match| match[:search] == "body" && match[:regexp].is_a?(Regexp) }
                      .map { |match| match[:regexp] }

def product_matched?(patterns, body)
  patterns.any? { |pattern| body.match?(pattern) }
end

# Reduced from the real Platypush 1.4.1 `/login` document. The same landing
# is served by 1.4.2, so the fixed build must also be fingerprinted.
LANDING = <<~HTML
  <!doctype html><html lang="en"><head><meta charset="utf-8">
  <title>platypush</title>
  <script defer="defer" src="/static/js/chunk-vendors.f13c1315.js"></script>
  <link rel="stylesheet" href="/fonts/poppins.css">
  <link rel="manifest" href="/manifest.json">
  <meta name="theme-color" content="#ffffff">
  <meta name="apple-mobile-web-app-title" content="Platypush">
  </head><body><noscript>platypush requires JavaScript</noscript>
  <div id="app"></div></body></html>
HTML
TITLE_ONLY = '<title>platypush</title><p>Platypush is a self-hosted automation platform.</p>'
MANIFEST_AND_APP = '<link rel="manifest" href="/manifest.json"><div id="app"></div>'
TITLE_AND_APP = '<title>platypush</title><div id="app"></div>'
TITLE_AND_MANIFEST = '<title>platypush</title><link rel="manifest" href="/manifest.json">'
OTHER_TITLE = LANDING.sub('<title>platypush</title>', '<title>Other Panel</title>')
PROSE = '<title>Documentation</title><p>This page mentions platypush and manifest.json.</p><div id="panel"></div>'
WRONG_ORDER = '<title>platypush</title><div id="app"></div><link rel="manifest" href="/manifest.json">'
FAR_APART = '<title>platypush</title>' + ('x' * 5000) + '<link rel="manifest" href="/manifest.json"><div id="app"></div>'

cases = {
  "real landing" => [LANDING, true],
  "title only" => [TITLE_ONLY, false],
  "manifest and mount only" => [MANIFEST_AND_APP, false],
  "title and mount only" => [TITLE_AND_APP, false],
  "title and manifest only" => [TITLE_AND_MANIFEST, false],
  "other product title" => [OTHER_TITLE, false],
  "prose mention" => [PROSE, false],
  "markers in another order" => [WRONG_ORDER, false],
  "markers beyond the bounded window" => [FAR_APART, false],
}

failed = false
cases.each do |label, (body, expected)|
  matched = product_matched?(body_patterns, body)
  next if matched == expected

  warn "FAIL: #{label}: expected #{expected}, got #{matched}"
  failed = true
end

abort "platypush plugin check failed" if failed
puts "platypush plugin check passed (#{cases.length} cases)"
