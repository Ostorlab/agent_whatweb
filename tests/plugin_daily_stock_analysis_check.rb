# Behavioral check for the Daily Stock Analysis plugin's product markers.
#
# Usage: ruby plugin_daily_stock_analysis_check.rb <plugins directory>
# Exits 1 if a genuine landing does not match or a lookalike does.

require_relative "whatweb_plugin_stub"

THEME = "<script>const storageKey = 'theme';</script>"
ROOT = '<div id="root"></div>'
TITLE = "<title>dsa-web</title>"

# The built static/index.html shipped by apps/dsa-web (vite build).
REAL_LANDING = <<~HTML
  <!doctype html>
  <html lang="en">
    <head>
      <meta charset="UTF-8" />
      <link rel="icon" type="image/svg+xml" href="/vite.svg" />
      <meta name="viewport" content="width=device-width, initial-scale=1.0" />
      #{THEME}
      <script type="module" crossorigin src="/assets/index-4f3c2a1b.js"></script>
      <link rel="stylesheet" crossorigin href="/assets/index-9e8d7c6b.css">
      #{TITLE}
    </head>
    <body>
      #{ROOT}
    </body>
  </html>
HTML

# The markers may appear in any head/body order.
REORDERED = <<~HTML
  <html><head>#{TITLE}</head><body>#{THEME}#{ROOT}</body></html>
HTML

TITLE_ONLY = <<~HTML
  <html><head>#{TITLE}</head><body>#{ROOT}</body></html>
HTML

THEME_AND_ROOT_ONLY = <<~HTML
  <html><head><title>dsa</title>#{THEME}</head><body>#{ROOT}</body></html>
HTML

TITLE_AND_ROOT_ONLY = <<~HTML
  <html><head>#{TITLE}</head><body>#{ROOT}</body></html>
HTML

# A different Vite app that reuses the title and mount point but another theme key.
OTHER_THEME = <<~HTML
  <html><head>#{TITLE}<script>const storageKey = 'color-mode';</script></head>
  <body>#{ROOT}</body></html>
HTML

# The backend's "Frontend Not Built" page served when static/ is absent.
FRONTEND_NOT_BUILT = <<~HTML
  <html><head><title>DSA - Frontend Not Built</title></head>
  <body><h1>Frontend Not Built</h1></body></html>
HTML

MENTION_ONLY = <<~HTML
  <html><head><title>Engineering notes</title></head>
  <body><p>We deployed dsa-web and its theme storageKey = 'theme' bootstrap.</p></body></html>
HTML

UNRELATED = <<~HTML
  <html><head><title>Acme Dashboard</title><script>const storageKey = 'theme';</script></head>
  <body><div id="root"></div></body></html>
HTML

plugins_directory = ARGV[0]
load File.join(plugins_directory, "daily_stock_analysis.rb")
plugin = Plugin.plugins.last
abort "unexpected plugin name: #{plugin.name.inspect}" unless plugin.name == "Daily Stock Analysis"
abort "unexpected plugin website: #{plugin.website.inspect}" unless plugin.website == "https://github.com/ZhuLinsen/daily_stock_analysis"
patterns = plugin.matches
                 .select { |match| (match[:search].nil? || match[:search] == "body") && match[:regexp] }
                 .map { |match| match[:regexp] }

def matched?(patterns, page)
  patterns.any? { |pattern| page.match?(pattern) }
end

FIXTURES = {
  "real built landing" => [REAL_LANDING, true],
  "reordered markers" => [REORDERED, true],
  "title and root only" => [TITLE_ONLY, false],
  "other theme key" => [OTHER_THEME, false],
  "theme and root only" => [THEME_AND_ROOT_ONLY, false],
  "title and theme only" => [TITLE_AND_ROOT_ONLY, false],
  "frontend not built" => [FRONTEND_NOT_BUILT, false],
  "mention only" => [MENTION_ONLY, false],
  "unrelated dashboard" => [UNRELATED, false],
}.freeze

failures = FIXTURES.filter_map do |name, (page, expected)|
  actual = matched?(patterns, page)
  "#{name}: expected #{expected}, got #{actual}" if actual != expected
end

if failures.empty?
  puts "Daily Stock Analysis plugin markers OK"
else
  warn failures.join("\n")
  exit 1
end

if ENV.key?("WHATWEB_BINARY")
  require_relative "whatweb_runtime_check"
  cases = FIXTURES.transform_values { |page, expected| [page, expected, nil, 200] }
  check_whatweb_runtime("Daily Stock Analysis", "daily_stock_analysis.rb", cases, plugins_directory)
end
