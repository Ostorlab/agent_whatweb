# Behavioral check for the Daptin plugin's product-specific markers.
#
# Usage: ruby plugin_daptin_check.rb <plugins directory>
# Exits 1 if a genuine Daptin landing does not match or a lookalike matches.

require_relative "whatweb_plugin_stub"

PRODUCT_LANDING = <<~HTML
  <!doctype html><html lang="en"><head>
    <meta charset="UTF-8" />
    <title>Daptin Admin</title>
    <meta property="og:type" content="website" />
    <meta property="og:url" content="https://github.com/daptin/daptin" />
    <meta property="og:title" content="Shadcn Admin" />
  </head><body><div id="root"></div></body></html>
HTML

PRODUCT_LANDING_ATTRS = <<~HTML
  <!doctype html><html><head>
    <title lang="en">Daptin Admin</title>
  </head><body>
    <p>Built from <a href="https://github.com/daptin/daptin">the project</a>.</p>
  </body></html>
HTML

TITLE_ONLY = <<~HTML
  <!doctype html><html><head><title>Daptin Admin</title></head>
  <body><h1>Admin dashboard</h1><p>Not the Daptin product.</p></body></html>
HTML

PROJECT_URL_ONLY = <<~HTML
  <!doctype html><html><head><title>Acme Console</title></head>
  <body><a href="https://github.com/daptin/daptin">Daptin on GitHub</a></body></html>
HTML

OTHER_PRODUCT = <<~HTML
  <!doctype html><html><head><title>Acme Admin</title></head>
  <body><h1>Acme</h1></body></html>
HTML

DOCS_TITLE = <<~HTML
  <!doctype html><html><head><title>Daptin Admin documentation</title></head>
  <body><p>Daptin is discussed here.</p></body></html>
HTML

plugins_directory = ARGV[0] or abort "usage: ruby plugin_daptin_check.rb <plugins directory>"
load File.join(plugins_directory, "daptin.rb")

plugin = Plugin.plugins.fetch(0)
abort "expected plugin name Daptin" unless plugin.name == "Daptin"
abort "expected website https://github.com/daptin/daptin" unless plugin.website == "https://github.com/daptin/daptin"

match = plugin.matches.fetch(0)
abort "expected :search => body" unless match[:search] == "body"
regexp = Regexp.new(match[:regexp])

cases = {
  "Daptin landing" => [PRODUCT_LANDING, true],
  "Daptin landing with title attributes and body link" => [PRODUCT_LANDING_ATTRS, true],
  "title-only page" => [TITLE_ONLY, false],
  "project URL only" => [PROJECT_URL_ONLY, false],
  "other product" => [OTHER_PRODUCT, false],
  "documentation title" => [DOCS_TITLE, false],
}

failures = cases.filter_map do |name, (body, expected)|
  actual = !body.match(regexp).nil?
  "#{name}: expected #{expected}, got #{actual}" if actual != expected
end

if failures.empty?
  puts "plugin_daptin_check: all #{cases.length} cases passed"
else
  warn failures.join("\n")
  exit 1
end

if ENV.key?("WHATWEB_BINARY")
  require_relative "whatweb_runtime_check"
  check_whatweb_runtime("Daptin", "daptin.rb", cases, plugins_directory)
end
