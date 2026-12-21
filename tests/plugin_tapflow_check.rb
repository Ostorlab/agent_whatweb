# Behavioral check for the Tapflow landing markers.
#
# Usage: ruby plugin_tapflow_check.rb <plugins directory>
# Exits 1 if a genuine Tapflow dashboard does not match or a lookalike matches.
# The landing document exposes no release string, so no version is asserted.

require_relative "whatweb_plugin_stub"

PRODUCT_0_25 = <<~HTML
  <!doctype html>
  <html lang="en">
    <head>
      <meta charset="UTF-8" />
      <meta name="viewport" content="width=device-width, initial-scale=1.0" />
      <link rel="icon" href="/favicon.svg" type="image/svg+xml" />
      <title>tapflow</title>
      <script type="module" crossorigin src="/assets/index-Cm17I31a.js"></script>
      <link rel="modulepreload" crossorigin href="/assets/vendor-react-BlPSzrEe.js">
      <link rel="stylesheet" crossorigin href="/assets/index-D_P99bPX.css">
    </head>
    <body>
      <div id="root"></div>
    </body>
  </html>
HTML

PRODUCT_0_26_1 = <<~HTML
  <!doctype html>
  <html lang="en">
    <head>
      <meta charset="UTF-8" />
      <link rel="icon" href="/favicon.svg" type="image/svg+xml" />
      <title>tapflow</title>
      <script type="module" crossorigin src="/assets/index-C1Fo8g_c.js"></script>
      <link rel="modulepreload" crossorigin href="/assets/vendor-react-BlPSzrEe.js">
      <link rel="stylesheet" crossorigin href="/assets/index-C2F1AgwB.css">
    </head>
    <body><div id="root"></div></body>
  </html>
HTML

PRODUCT_0_36_0 = <<~HTML
  <!doctype html>
  <html lang="en">
    <head>
      <meta charset="UTF-8" />
      <meta property="og:type" content="website" />
      <meta property="og:title" content="tapflow" />
      <meta property="og:description" content="Test your team's iOS and Android builds in the browser." />
      <title>tapflow</title>
      <script type="module" crossorigin src="/assets/index-DdMDKqtF.js"></script>
      <link rel="modulepreload" crossorigin href="/assets/vendor-react-DTSdA8m-.js">
    </head>
    <body><div id="root"></div></body>
  </html>
HTML

TITLE_ONLY = <<~HTML
  <!doctype html><html><head><title>tapflow</title></head>
  <body><h1>Tapflow documentation</h1></body></html>
HTML

TITLE_AND_ROOT_ONLY = <<~HTML
  <!doctype html><html><head><title>tapflow</title></head>
  <body><div id="root"></div><script src="/static/app.js"></script></body></html>
HTML

TITLE_ROOT_AND_INDEX_ONLY = <<~HTML
  <!doctype html><html><head><title>tapflow</title></head>
  <body><div id="root"></div>
  <script type="module" src="/assets/index-C1Fo8g_c.js"></script></body></html>
HTML

TAPFLOW_DOCS_CODE_SAMPLE = <<~HTML
  <!doctype html><html><head><title>tapflow</title></head>
  <body><pre>&lt;script src="/assets/index-C1Fo8g_c.js"&gt;
&lt;link href="/assets/vendor-react-BlPSzrEe.js"&gt;</pre>
  <div id="root"></div></body></html>
HTML

OTHER_PRODUCT = <<~HTML
  <!doctype html><html><head><title>Acme dashboard</title>
  <script type="module" src="/assets/index-abc.js"></script>
  <link rel="modulepreload" href="/assets/vendor-react-abc.js"></head>
  <body><div id="root"></div></body></html>
HTML

plugins_directory = ARGV[0] or abort "usage: ruby plugin_tapflow_check.rb <plugins directory>"
load File.join(plugins_directory, "tapflow.rb")

plugin = Plugin.plugins.fetch(0)
abort "expected plugin name Tapflow" unless plugin.name == "Tapflow"
abort "expected website https://github.com/jo-duchan/tapflow" unless plugin.website == "https://github.com/jo-duchan/tapflow"

identity = plugin.matches.select { |match| match[:regexp].is_a?(Regexp) }
abort "expected at least one regexp identity matcher" if identity.empty?
abort "expected a body-scoped identity matcher" unless identity.any? { |match| match[:search] == "body" }

cases = {
  "Tapflow 0.25.0 dashboard" => [PRODUCT_0_25, true],
  "Tapflow 0.26.1 dashboard" => [PRODUCT_0_26_1, true],
  "Tapflow 0.36.0 dashboard with link-preview meta" => [PRODUCT_0_36_0, true],
  "title only" => [TITLE_ONLY, false],
  "title and root only" => [TITLE_AND_ROOT_ONLY, false],
  "title, root and index bundle only" => [TITLE_ROOT_AND_INDEX_ONLY, false],
  "tapflow documentation quoting a bundle path" => [TAPFLOW_DOCS_CODE_SAMPLE, false],
  "other product" => [OTHER_PRODUCT, false],
}

failures = cases.filter_map do |name, (body, expected_product)|
  actual_product = identity.any? { |match| body.match?(match[:regexp]) }
  if actual_product != expected_product
    "#{name}: expected product #{expected_product}, got #{actual_product}"
  end
end

if failures.empty?
  puts "plugin_tapflow_check: all #{cases.length} cases passed"
else
  warn failures.join("\n")
  exit 1
end

if ENV.key?("WHATWEB_BINARY")
  require_relative "whatweb_runtime_check"
  check_whatweb_runtime("Tapflow", "tapflow.rb", cases, plugins_directory)
end
