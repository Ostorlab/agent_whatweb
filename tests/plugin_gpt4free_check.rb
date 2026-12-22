# Behavioral check for the GPT4Free landing markers.
#
# Usage: ruby plugin_gpt4free_check.rb <plugins directory>
# Exits 1 if a genuine gpt4free landing does not match or a lookalike matches.
# The landings expose no release string, so no version is asserted.

require_relative "whatweb_plugin_stub"

GUI = <<~HTML
  <!doctype html><html><head><meta charset="utf-8">
  <title>Tools · GPT4Free</title>
  <meta property="og:type" content="website">
  <meta property="og:site_name" content="GPT4Free">
  <link rel="canonical" href="https://g4f.dev/home.html">
  </head><body><h1>GPT4Free</h1></body></html>
HTML

GUI_NO_OG = <<~HTML
  <!doctype html><html><head><title>Tools · GPT4Free</title></head>
  <body><h1>GPT4Free</h1></body></html>
HTML

GUI_REORDERED_META = <<~HTML
  <!doctype html><html><head><meta charset="utf-8">
  <meta content="GPT4Free" property="og:site_name">
  <title>Tools · GPT4Free</title></head><body></body></html>
HTML

GUI_TEXT_ONLY = <<~HTML
  <!doctype html><html><head><title>Tools · GPT4Free</title></head>
  <body><p>og:site_name content="GPT4Free"</p></body></html>
HTML

OTHER_GUI = <<~HTML
  <!doctype html><html><head><title>Tools · Other</title>
  <meta property="og:site_name" content="Other"></head><body></body></html>
HTML

V1 = <<~HTML
  <!doctype html><html><head><meta charset="utf-8">
  <title>g4f /v1 API</title></head><body><h2>Interfaces</h2></body></html>
HTML

DOCS = <<~HTML
  <!doctype html><html><head><title>Integration guide</title></head>
  <body><p>g4f /v1 API and Tools · GPT4Free</p></body></html>
HTML

CODE_SAMPLE = <<~HTML
  <!doctype html><html><head><title>Examples</title></head>
  <body><pre>&lt;title&gt;Tools · GPT4Free&lt;/title&gt;
  &lt;meta property="og:site_name" content="GPT4Free"&gt;</pre></body></html>
HTML

plugins_directory = ARGV[0] or abort "usage: ruby plugin_gpt4free_check.rb <plugins directory>"
load File.join(plugins_directory, "gpt4free.rb")

plugin = Plugin.plugins.fetch(0)
abort "expected plugin name GPT4Free" unless plugin.name == "GPT4Free"
abort "expected website https://github.com/xtekky/gpt4free" unless plugin.website == "https://github.com/xtekky/gpt4free"

identity = plugin.matches.select { |match| match[:regexp].is_a?(Regexp) }
abort "expected at least one regexp identity matcher" if identity.empty?

cases = {
  "GPT4Free GUI landing" => [GUI, true],
  "GPT4Free GUI landing with reordered og:site_name attributes" => [GUI_REORDERED_META, true],
  "GPT4Free GUI landing without og:site_name" => [GUI_NO_OG, false],
  "GPT4Free GUI title with og:site_name text outside a meta tag" => [GUI_TEXT_ONLY, false],
  "other product with the same GUI title shape" => [OTHER_GUI, false],
  "gpt4free /v1 API landing" => [V1, true],
  "documentation mentioning both landing strings" => [DOCS, false],
  "escaped landing markup in a code sample" => [CODE_SAMPLE, false],
}

failures = cases.filter_map do |name, (body, expected_product)|
  actual_product = identity.any? { |match| body.match?(match[:regexp]) }
  "#{name}: expected product #{expected_product}, got #{actual_product}" if actual_product != expected_product
end

if failures.empty?
  puts "plugin_gpt4free_check: all #{cases.length} cases passed"
else
  warn failures.join("\n")
  exit 1
end

if ENV.key?("WHATWEB_BINARY")
  require_relative "whatweb_runtime_check"
  check_whatweb_runtime("GPT4Free", "gpt4free.rb", cases, plugins_directory)
end
