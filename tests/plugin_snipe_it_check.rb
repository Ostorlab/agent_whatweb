# Behavioral check for the Snipe-IT plugin's login-document markers.
#
# Usage: ruby plugin_snipe_it_check.rb <plugins directory>
# Exits 1 if a Snipe-IT login document does not match or a lookalike does.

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

plugins_directory = ARGV[0] or abort "usage: ruby plugin_snipe_it_check.rb <plugins directory>"
load File.join(plugins_directory, "snipe_it.rb")
plugin = Plugin.plugins.last
abort "expected the Snipe-IT plugin to be defined" if plugin.nil?
abort "unexpected plugin name: #{plugin.name}" unless plugin.name == "Snipe-IT"
abort "unexpected plugin version: #{plugin.version.inspect}" unless plugin.version == "0.1"
abort "expected plugin authors to include Ostorlab" unless Array(plugin.authors) == ["Ostorlab"]
abort "expected a plugin description" unless plugin.description.is_a?(String) && !plugin.description.empty?
abort "unexpected plugin website: #{plugin.website.inspect}" unless plugin.website == "https://snipeitapp.com"

body_matches = plugin.matches.select do |match|
  match[:search] == "body" && match[:regexp].is_a?(Regexp)
end
abort "expected one body regexp match" unless body_matches.length == 1
body_pattern = body_matches.first[:regexp]

def product_matched?(pattern, body)
  body.match?(pattern)
end

# Reduced from the unauthenticated Snipe-IT 8.8.0 login document: the
# window.snipeit bootstrap object and the bundled CSS asset are the markers.
LOGIN_8_8_0 = <<~HTML
  <!doctype html>
  <html lang="en">
  <head>
  <meta charset="utf-8">
  <title>Snipe-IT Asset Management</title>
  <link rel="stylesheet" href="https://snipe.example/css/dist/all.css?id=7c1a0f5e">
  <script>
  window.snipeit = {"settings":{"per_page":50,"version":true},"user":null};
  </script>
  </head>
  <body>
  <form action="https://snipe.example/login" method="POST">
  <input type="text" name="username" id="username">
  <input type="password" name="password" id="password">
  </form>
  </body>
  </html>
HTML

# Reduced from the unauthenticated Snipe-IT 8.8.1 login document. The login
# page carries no release string, so it is a product match without a version.
LOGIN_8_8_1 = <<~HTML
  <!doctype html>
  <html lang="en">
  <head>
  <meta charset="utf-8">
  <title>Snipe-IT Asset Management</title>
  <link rel="stylesheet" href="https://snipe.example/css/dist/all.css?id=0b2d41c9">
  <script>
  window.snipeit = {"settings":{"per_page":50,"version":true},"user":null};
  </script>
  </head>
  <body>
  <form action="https://snipe.example/login" method="POST">
  <input type="text" name="username" id="username">
  <input type="password" name="password" id="password">
  </form>
  </body>
  </html>
HTML

GENERIC_PYTHON_LOGIN = <<~HTML
  <!doctype html>
  <html lang="en">
  <head>
  <meta charset="utf-8">
  <title>Sign in</title>
  <link rel="stylesheet" href="/static/login.css">
  </head>
  <body>
  <form method="post">
  <input type="text" name="username">
  <input type="password" name="password">
  <button type="submit">Sign in</button>
  </form>
  </body>
  </html>
HTML

REVERSED_MARKERS = <<~HTML
  <!doctype html><html><head>
  <link rel="stylesheet" href="/css/dist/all.css">
  <script>window.snipeit = {"settings":{}};</script>
  </head><body></body></html>
HTML

CASE_WHITESPACE_VARIANT = <<~HTML
  <!doctype html><html><head>
  <script>WINDOW.SNIPEIT
  = {"settings":{}};</script>
  <link rel="stylesheet" href="/CSS/DIST/ALL.CSS">
  </head><body></body></html>
HTML

BOOTSTRAP_ONLY = '<!doctype html><html><head><script>window.snipeit = {"settings":{}};</script></head><body></body></html>'
ASSET_ONLY = '<!doctype html><html><head><link rel="stylesheet" href="/css/dist/all.css"></head><body></body></html>'
BOOTSTRAP_PROPERTY = '<!doctype html><html><head><script>window.snipeit.version = "8.8.1";</script><link rel="stylesheet" href="/css/dist/all.css"></head><body></body></html>'
UNRELATED_STYLESHEET = '<!doctype html><html><head><script>window.snipeit = {"settings":{}};</script><link rel="stylesheet" href="/css/app.css"></head><body></body></html>'
WRONG_SPACING = '<!doctype html><html><head><script>window . snipeit = {"settings":{}};</script><link rel="stylesheet" href="/css/dist/all.css"></head><body></body></html>'

cases = {
  'Snipe-IT 8.8.0 login document' => [LOGIN_8_8_0, true],
  'Snipe-IT 8.8.1 login document' => [LOGIN_8_8_1, true],
  'generic Python login look-alike' => [GENERIC_PYTHON_LOGIN, false],
  'asset marker before bootstrap script' => [REVERSED_MARKERS, true],
  'case and whitespace variant' => [CASE_WHITESPACE_VARIANT, true],
  'bootstrap marker only' => [BOOTSTRAP_ONLY, false],
  'asset marker only' => [ASSET_ONLY, false],
  'bootstrap property without assignment' => [BOOTSTRAP_PROPERTY, false],
  'bootstrap plus unrelated stylesheet' => [UNRELATED_STYLESHEET, false],
  'wrong spacing between window and bootstrap object' => [WRONG_SPACING, false],
}

failures = cases.filter_map do |name, (body, expected_product)|
  actual_product = product_matched?(body_pattern, body)
  "#{name}: expected #{expected_product}, got #{actual_product}" if actual_product != expected_product
end
abort failures.join("\n") unless failures.empty?
puts "snipe_it: all #{cases.length} marker cases passed"

if ENV.key?("WHATWEB_BINARY")
  require_relative "whatweb_runtime_check"
  check_whatweb_runtime("Snipe-IT", "snipe_it.rb", cases, plugins_directory)
end
