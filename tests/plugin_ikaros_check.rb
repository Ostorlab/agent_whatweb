# Behavioral check for the Ikaros plugin's product-specific markers.
#
# Usage: ruby plugin_ikaros_check.rb <plugins directory>
# Exits 1 if a genuine Ikaros landing does not match or a lookalike matches.

require_relative "whatweb_plugin_stub"

PRODUCT = <<~HTML
  <!DOCTYPE html>
  <html xmlns="http://www.w3.org/1999/xhtml">
  <head>
      <meta charset="UTF-8">
      <link href="/theme/simple/static/favicon.ico" rel="icon">
      <title>Ikaros</title>
  </head>
  <body>
  <div>
      <h2>
          Ikaros default home page with theme simple.
      </h2>
      <a href="/console">管理</a>
  </div>
  </body>
  </html>
HTML

PRODUCT_HEADING_FIRST = <<~HTML
  <!DOCTYPE html><html><body>
  <h2>Ikaros default home page with theme simple.</h2>
  <title>Ikaros</title>
  </body></html>
HTML

TITLE_ONLY = <<~HTML
  <!DOCTYPE html><html><head><title>Ikaros</title></head>
  <body><h1>Download</h1><p>Ikaros is a media server.</p></body></html>
HTML

HOME_ONLY = <<~HTML
  <!DOCTYPE html><html><head><title>Documentation</title></head>
  <body><h2>Ikaros default home page with theme simple.</h2></body></html>
HTML

OTHER_PRODUCT = <<~HTML
  <!DOCTYPE html><html><head><title>Ikaros Backup Manager</title></head>
  <body><h2>Ikaros default home page with theme simple.</h2></body></html>
HTML

plugins_directory = ARGV[0] or abort "usage: ruby plugin_ikaros_check.rb <plugins directory>"
load File.join(plugins_directory, "ikaros.rb")

plugin = Plugin.plugins.fetch(0)
abort "expected plugin name Ikaros" unless plugin.name == "Ikaros"
abort "expected website https://github.com/ikaros-dev/ikaros" unless plugin.website == "https://github.com/ikaros-dev/ikaros"

match = plugin.matches.fetch(0)
abort "expected :search => body" unless match[:search] == "body"
regexp = Regexp.new(match[:regexp])

cases = {
  "Ikaros default home page" => [PRODUCT, true],
  "Ikaros heading before title" => [PRODUCT_HEADING_FIRST, true],
  "title-only page" => [TITLE_ONLY, false],
  "home-heading-only page" => [HOME_ONLY, false],
  "other product with the heading" => [OTHER_PRODUCT, false],
}

failures = cases.filter_map do |name, (body, expected)|
  actual = !body.match(regexp).nil?
  "#{name}: expected #{expected}, got #{actual}" if actual != expected
end

# A page that repeats one marker without the other must not walk the bounded
# window for every occurrence. The large repeated bodies stay below the
# repository's 1 s regex budget.
large_bodies = {
  "large repeated title" => "<title>Ikaros</title>" * 3_000,
  "large repeated heading" => "<p>Ikaros default home page</p>" * 3_000,
}
large_bodies.each do |name, body|
  started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  actual = !body.match(regexp).nil?
  elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
  failures << "#{name}: expected false, got #{actual}" if actual
  failures << "#{name}: slower than 1s (#{elapsed.round(3)}s)" if elapsed >= 1.0
end

if failures.empty?
  puts "plugin_ikaros_check: all #{cases.length + large_bodies.length} cases passed"
else
  warn failures.join("\n")
  exit 1
end

if ENV.key?("WHATWEB_BINARY")
  require_relative "whatweb_runtime_check"
  check_whatweb_runtime("Ikaros", "ikaros.rb", cases, plugins_directory)
end
