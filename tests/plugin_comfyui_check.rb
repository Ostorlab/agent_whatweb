# Behavioral check for the ComfyUI landing markers.
#
# Usage: ruby plugin_comfyui_check.rb <plugins directory>
# Exits 1 if a genuine ComfyUI landing does not match or a lookalike matches.
# The landing document exposes no release string, so no version is asserted.

require_relative "whatweb_plugin_stub"

PRODUCT = <<~HTML
  <!doctype html><html lang="en"><head><link rel="stylesheet" href="user.css">
  <meta charset="UTF-8"/><link rel="icon" type="image/x-icon" href="./assets/favicon.ico"/>
  <title>ComfyUI</title></head>
  <body class="litegraph grid"><div id="splash-loader" role="status" aria-label="Loading ComfyUI">
  <svg><defs><mask id="comfy-mask-splash"></mask></defs></svg></div>
  <script type="module" crossorigin src="./assets/index-D8i_58Jp.js"></script></body></html>
HTML

PRODUCT_WITH_REBRANDED_BODY_TEXT = PRODUCT.sub(
  "<body class=\"litegraph grid\">",
  "<body class=\"litegraph grid\"><h1>Acme inference studio</h1>"
)

TITLE_ONLY = <<~HTML
  <!doctype html><html><head><title>ComfyUI</title></head>
  <body><h1>ComfyUI documentation</h1></body></html>
HTML

TITLE_AND_SPLASH_ONLY = <<~HTML
  <!doctype html><html><head><title>ComfyUI</title></head>
  <body><div id="splash-loader"></div></body></html>
HTML

WRONG_TITLE = PRODUCT.sub("<title>ComfyUI</title>", "<title>Acme Studio</title>")

OTHER_PRODUCT = <<~HTML
  <!doctype html><html><head><title>Dashboard</title></head>
  <body><div id="splash-loader" role="status" aria-label="Loading Dashboard"></div></body></html>
HTML

DOCS_CODE_SAMPLE = <<~HTML
  <!doctype html><html><head><title>ComfyUI integrations</title></head>
  <body><pre>&lt;title&gt;ComfyUI&lt;/title&gt;
  &lt;div id="splash-loader" aria-label="Loading ComfyUI"&gt;</pre></body></html>
HTML

plugins_directory = ARGV[0] or abort "usage: ruby plugin_comfyui_check.rb <plugins directory>"
load File.join(plugins_directory, "comfyui.rb")

plugin = Plugin.plugins.fetch(0)
abort "expected plugin name ComfyUI" unless plugin.name == "ComfyUI"
abort "expected website https://github.com/comfyanonymous/ComfyUI" unless plugin.website == "https://github.com/comfyanonymous/ComfyUI"

identity = plugin.matches.select { |match| match[:regexp].is_a?(Regexp) }
abort "expected at least one regexp identity matcher" if identity.empty?

cases = {
  "ComfyUI built landing" => [PRODUCT, true],
  "ComfyUI with rebranded body text" => [PRODUCT_WITH_REBRANDED_BODY_TEXT, true],
  "title only" => [TITLE_ONLY, false],
  "title and splash without the loading label" => [TITLE_AND_SPLASH_ONLY, false],
  "wrong title with splash markers" => [WRONG_TITLE, false],
  "other product" => [OTHER_PRODUCT, false],
  "documentation code sample" => [DOCS_CODE_SAMPLE, false],
}

failures = cases.filter_map do |name, (body, expected_product)|
  actual_product = identity.any? { |match| body.match?(match[:regexp]) }
  "#{name}: expected product #{expected_product}, got #{actual_product}" if actual_product != expected_product
end

if failures.empty?
  puts "plugin_comfyui_check: all #{cases.length} cases passed"
else
  warn failures.join("\n")
  exit 1
end

if ENV.key?("WHATWEB_BINARY")
  require_relative "whatweb_runtime_check"
  check_whatweb_runtime("ComfyUI", "comfyui.rb", cases, plugins_directory)
end
