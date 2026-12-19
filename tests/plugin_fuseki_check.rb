# Behavioral check for the Apache Jena Fuseki landing markers.
#
# Usage: ruby plugin_fuseki_check.rb <plugins directory>
# Exits 1 if a genuine Fuseki landing does not match or a lookalike matches.

require_relative "whatweb_plugin_stub"

# Mirrors the landing served by Apache Jena Fuseki 6.2.0, 6.3.0 and 6.4.0.
PRODUCT_LANDING = <<~HTML
  <!DOCTYPE html>
  <html lang="en">
    <head>
      <meta charset="utf-8">
      <title>Apache Jena Fuseki UI</title>
      <script type="module" crossorigin src="./static/index-BcLXoO2L.js"></script>
      <link rel="stylesheet" href="./static/index-DcSw8Duk.css">
    </head>
    <body><div id="app"></div></body>
  </html>
HTML

PRODUCT_LANDING_WHITESPACE = <<~HTML
  <!doctype html>
  <html><head>
    <title>
      Apache Jena Fuseki UI
    </title>
    <script src="/static/index-abc123.js"></script>
  </head><body><div id="app"></div></body></html>
HTML

TITLE_ONLY = <<~HTML
  <!doctype html><html><head><title>Apache Jena Fuseki UI</title></head>
  <body><h1>Apache Jena Fuseki</h1><p>Documentation for the RDF server.</p></body></html>
HTML

STATIC_ONLY = <<~HTML
  <!doctype html><html><head><title>Acme Console</title>
  <script type="module" src="/static/index-abc123.js"></script></head>
  <body><div id="app"></div></body></html>
HTML

DOCS_MENTION = <<~HTML
  <!doctype html><html><head><title>Fuseki documentation</title></head>
  <body><h1>Apache Jena Fuseki UI</h1>
  <p>The page title of the administration UI is Apache Jena Fuseki UI.</p></body></html>
HTML

NON_UI_TITLE = <<~HTML
  <!doctype html><html><head><title>Apache Jena Fuseki</title>
  <script src="./static/index-BcLXoO2L.js"></script></head>
  <body><div id="app"></div></body></html>
HTML

OTHER_PRODUCT = <<~HTML
  <!doctype html><html><head><title>Acme Data Console</title>
  <script src="./static/index-BcLXoO2L.js"></script></head>
  <body><div id="app"></div></body></html>
HTML

JSON_DOCUMENT = '{"version":"6.3.0","datasets":[]}'

plugins_directory = ARGV[0] or abort "usage: ruby plugin_fuseki_check.rb <plugins directory>"
load File.join(plugins_directory, "fuseki.rb")

plugin = Plugin.plugins.fetch(0)
abort "expected plugin name Apache Jena Fuseki" unless plugin.name == "Apache Jena Fuseki"
abort "expected website https://jena.apache.org/documentation/fuseki2/" unless plugin.website == "https://jena.apache.org/documentation/fuseki2/"

match = plugin.matches.fetch(0)
abort "expected :search => body" unless match[:search] == "body"
regexp = Regexp.new(match[:regexp])

cases = {
  "Fuseki 6.3.0 landing" => [PRODUCT_LANDING, true],
  "Fuseki whitespace landing" => [PRODUCT_LANDING_WHITESPACE, true],
  "title only" => [TITLE_ONLY, false],
  "static bundle only" => [STATIC_ONLY, false],
  "docs page mentioning the title" => [DOCS_MENTION, false],
  "non-UI Fuseki title" => [NON_UI_TITLE, false],
  "other product" => [OTHER_PRODUCT, false],
  "JSON document" => [JSON_DOCUMENT, false],
}

failures = cases.filter_map do |name, (body, expected)|
  actual = !body.match(regexp).nil?
  "#{name}: expected #{expected}, got #{actual}" if actual != expected
end

if failures.empty?
  puts "plugin_fuseki_check: all #{cases.length} cases passed"
else
  warn failures.join("\n")
  exit 1
end

# Exercise the installed WhatWeb runtime when integration checks are enabled.
if ENV.key?("WHATWEB_BINARY")
  require_relative "whatweb_runtime_check"
  check_whatweb_runtime("Apache Jena Fuseki", "fuseki.rb", cases, plugins_directory)
end
