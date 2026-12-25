# Behavioral check for the Pinry plugin's product markers.
#
# Usage: ruby plugin_pinry_check.rb <plugins directory>
# Exits 1 if a genuine Pinry SPA landing does not match, or a lookalike that
# merely names the product matches.
#
# The positive pages are reconstructed from the upstream
# pinry-spa/public/index.html shipped with v2.1.15/v2.1.16: the exact title,
# the packaged favicon link and the Vue app mount. They are not plugin-derived
# mutations.
require_relative "whatweb_plugin_stub"

def landing(title: "Pinry", base: "/")
  <<~HTML
    <!DOCTYPE html>
    <html lang="en">
      <head>
        <meta charset="utf-8">
        <meta http-equiv="X-UA-Compatible" content="IE=edge">
        <meta name="viewport" content="width=device-width,initial-scale=1.0">
        <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/@mdi/font@2.5.94/css/materialdesignicons.min.css">
        <link rel="icon" href="#{base}favicon.png">
        <title>#{title}</title>
      </head>
      <body>
        <noscript>
          <strong>We're sorry but Pinry doesn't work properly without JavaScript enabled. Please enable it to continue.</strong>
        </noscript>
        <div id="app"></div>
      </body>
    </html>
  HTML
end

POSITIVE = {
  "root landing" => landing,
  "subpath landing" => landing(base: "/pinry/"),
}

NEGATIVE = {
  "title only" => <<~HTML,
    <html><head><title>Pinry</title></head><body>Pinry</body></html>
  HTML
  "title and favicon without the app mount" => <<~HTML,
    <html><head>
    <link rel="icon" href="/favicon.png">
    <title>Pinry</title></head>
    <body></body></html>
  HTML
  "title and app mount without the favicon" => <<~HTML,
    <html><head><title>Pinry</title></head>
    <body><div id="app"></div></body></html>
  HTML
  "mount and favicon without the title" => <<~HTML,
    <html><head>
    <link rel="icon" href="/favicon.png">
    <title>Image board</title></head>
    <body><div id="app"></div></body></html>
  HTML
  "another Vue app" => <<~HTML,
    <html><head>
    <link rel="icon" href="/favicon.png">
    <title>Pinboard</title></head>
    <body><div id="app"></div></body></html>
  HTML
  "prose mention" => <<~HTML,
    <html><head>
    <link rel="icon" href="/favicon.png">
    <title>Dashboard</title></head>
    <body><div id="app"></div><p>Bookmarks are stored with Pinry.</p></body></html>
  HTML
  "API documentation page" => <<~HTML,
    <html><head><title>PinryAPI</title></head>
    <body><h1>Pinry API documentation</h1></body></html>
  HTML
}

plugins_directory = ARGV[0]
load File.join(plugins_directory, "pinry.rb")

if Plugin.plugins.empty?
  warn "FAIL: pinry.rb did not register a plugin"
  exit 1
end

plugin = Plugin.plugins.first
unless plugin.name == "Pinry"
  warn "FAIL: plugin name expected \"Pinry\", got #{plugin.name.inspect}"
  exit 1
end

matches = plugin.matches || []
unless matches.any? { |match| match.is_a?(Hash) && match[:search] == "body" }
  warn "FAIL: plugin defines no :search => body match entry"
  exit 1
end
regexps = matches.filter_map do |match|
  next unless match.is_a?(Hash)
  next unless match[:search].nil? || match[:search] == "body"
  next unless match.key?(:regexp) && !match[:regexp].nil?

  match[:regexp]
end
if regexps.empty?
  warn "FAIL: plugin has no nil/body :regexp match entry"
  exit 1
end

POSITIVE.each do |name, page|
  unless regexps.any? { |pattern| page.match?(pattern) }
    warn "FAIL: positive #{name.inspect} did not match"
    exit 1
  end
end

NEGATIVE.each do |name, page|
  if regexps.any? { |pattern| page.match?(pattern) }
    warn "FAIL: negative #{name.inspect} matched"
    exit 1
  end
end

puts "Pinry plugin: #{POSITIVE.length} positives and #{NEGATIVE.length} negatives passed"

if ENV.key?("WHATWEB_BINARY")
  require_relative "whatweb_runtime_check"
  cases = POSITIVE.transform_values { |page| [page, true, nil, 200] }
  NEGATIVE.each { |name, page| cases[name] = [page, false, nil, 200] }
  check_whatweb_runtime("Pinry", "pinry.rb", cases, plugins_directory)
end
