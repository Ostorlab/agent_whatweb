# Behavioral check for the local-content-share plugin's product markers.
#
# Usage: ruby plugin_local_content_share_check.rb <plugins directory>
# Exits 1 if a genuine landing does not match or a lookalike does.

require "json"
require_relative "whatweb_plugin_stub"
require_relative "whatweb_runtime_check"

TITLE = '<title>Local Content Share</title>'
MANIFEST = '<link rel="manifest" href="/manifest.json">'
BRAND = '<h1 class="text-3xl sm:text-4xl font-bold text-mauve">Local-Content-Share</h1>'

REAL_LANDING = <<~HTML
  <!DOCTYPE html><html lang="en"><head>
  <meta charset="UTF-8">
  #{TITLE}
  <link rel="stylesheet" href="/static/fontawesome/css/all.min.css">
  <link href="/static/css/inter.css" rel="stylesheet">
  <link rel="icon" type="image/x-icon" href="/favicon.ico">
  #{MANIFEST}
  <link rel="apple-touch-icon" href="/icon-192.png">
  </head><body><main>
  <h1 class="text-3xl sm:text-4xl font-bold text-mauve">Local-Content-Share</h1>
  </main></body></html>
HTML

WRONG_HEADING = <<~HTML
  <!DOCTYPE html><html><head>#{TITLE}#{MANIFEST}</head>
  <body><h1>Something Else</h1></body></html>
HTML

MISSING_MANIFEST = <<~HTML
  <!DOCTYPE html><html><head>#{TITLE}</head>
  <body>#{BRAND}</body></html>
HTML

TITLE_ONLY = <<~HTML
  <!DOCTYPE html><html><head>#{TITLE}</head><body></body></html>
HTML

WRONG_ORDER = <<~HTML
  <!DOCTYPE html><html><head>#{MANIFEST}#{TITLE}</head>
  <body>#{BRAND}</body></html>
HTML

FAR_MARKER = <<~HTML
  <!DOCTYPE html><html><head>#{TITLE}</head><body>
  <p>#{'filler ' * 30_000}</p>
  #{MANIFEST}#{BRAND}</body></html>
HTML

UNRELATED = <<~HTML
  <!DOCTYPE html><html><head><title>Acme Share</title>
  <link rel="manifest" href="/manifest.json"></head>
  <body><h1>Acme Share</h1></body></html>
HTML

ESCAPED = <<~HTML
  <!DOCTYPE html><html><head><title>Engineering notes</title></head><body><pre>
  &lt;title&gt;Local Content Share&lt;/title&gt;
  &lt;link rel="manifest" href="/manifest.json"&gt;
  &lt;h1&gt;Local-Content-Share&lt;/h1&gt;</pre></body></html>
HTML

plugins_directory = ARGV[0]
load File.join(plugins_directory, "local_content_share.rb")
plugin = Plugin.plugins.last
abort "unexpected plugin name: #{plugin.name.inspect}" unless plugin.name == "local-content-share"
abort "unexpected plugin website: #{plugin.website.inspect}" unless plugin.website == "https://github.com/Tanq16/local-content-share"
patterns = plugin.matches
                 .select { |match| (match[:search].nil? || match[:search] == "body") && match[:regexp] }
                 .map { |match| match[:regexp] }
abort "plugin exports no body regexp" if patterns.empty?

def matched?(patterns, page)
  patterns.any? { |pattern| page.match?(pattern) }
end

cases = {
  "real landing" => [REAL_LANDING, true, nil],
  "wrong heading" => [WRONG_HEADING, false, nil],
  "missing manifest" => [MISSING_MANIFEST, false, nil],
  "title only" => [TITLE_ONLY, false, nil],
  "wrong order" => [WRONG_ORDER, false, nil],
  "marker outside the window" => [FAR_MARKER, false, nil],
  "unrelated share page" => [UNRELATED, false, nil],
  "escaped metadata quote" => [ESCAPED, false, nil],
}

cases.each do |name, (page, expected, _)|
  actual = matched?(patterns, page)
  abort "#{name}: expected #{expected}, got #{actual}" unless actual == expected
end

if ENV.key?("WHATWEB_BINARY")
  check_whatweb_runtime("local-content-share", "local_content_share.rb", cases, plugins_directory)
end

puts "all #{cases.length} local-content-share marker cases passed"
