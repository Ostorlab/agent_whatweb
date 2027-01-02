# Behavioral check for the Data-Analysis-Agent landing fingerprint.
#
# Usage: ruby plugin_data_analysis_agent_check.rb <plugins directory>
# Exits 1 if the real 1.7.1/1.7.2 landings do not match with the right
# version, or a lookalike matches. When WHATWEB_BINARY is set, the fixtures are
# also run through the real WhatWeb runtime.

require_relative "whatweb_plugin_stub"

FIXTURES = File.join(__dir__, "fixtures", "data_analysis_agent")
LANDING_171 = File.read(File.join(FIXTURES, "landing-1.7.1.html"))
LANDING_172 = File.read(File.join(FIXTURES, "landing-1.7.2.html"))

OTHER_PRODUCT = <<~HTML
  <!doctype html><html lang="en"><head><title>Dashboard</title></head>
  <body><span class="sb-brand-tagline">Intelligent Analysis Agent</span>
  <button data-action="addMcpServer">Add</button></body></html>
HTML

TAGLINE_ONLY = <<~HTML
  <!doctype html><html><head><title>Landing</title></head>
  <body><span class="sb-brand-tagline">Intelligent Analysis Agent</span></body></html>
HTML

ACTION_ONLY = <<~HTML
  <!doctype html><html><head><title>Landing</title></head>
  <body><button data-action="addMcpServer">Add</button>
  <script src="/static/js/theme_bootstrap.js"></script></body></html>
HTML

TITLE_ONLY = <<~HTML
  <!doctype html><html lang="zh-CN"><head><title>智析Agent</title></head>
  <body><h1>智析 Agent</h1></body></html>
HTML

DOCS_SAMPLE = <<~HTML
  <!doctype html><html><head><title>Integrations</title></head><body><pre>
  &lt;span class="sb-brand-tagline"&gt;Intelligent Analysis Agent&lt;/span&gt;
  &lt;button data-action="addMcpServer"&gt;Add&lt;/button&gt;
  &lt;script src="/static/js/theme_bootstrap.js"&gt;&lt;/script&gt;
  </pre></body></html>
HTML

MISSING_ACTION = LANDING_171.gsub('data-action="addMcpServer"', 'data-action="other"')
NO_VERSION = LANDING_171.sub("theme_bootstrap.js?v=v1.7.1", "theme_bootstrap.js")

plugins_directory = ARGV[0] or abort "usage: ruby plugin_data_analysis_agent_check.rb <plugins directory>"
load File.join(plugins_directory, "data_analysis_agent.rb")
plugin = Plugin.plugins.fetch(0)
abort "expected plugin name Data-Analysis-Agent" unless plugin.name == "Data-Analysis-Agent"
abort "expected website https://github.com/Zafer-Liu/Data-Analysis-Agent" unless plugin.website == "https://github.com/Zafer-Liu/Data-Analysis-Agent"

product_matchers = plugin.matches.select { |match| match[:regexp].is_a?(Regexp) }
version_matchers = plugin.matches.select { |match| match[:version].is_a?(Regexp) }
combined = plugin.matches.select do |match|
  match[:regexp].is_a?(Regexp) && match[:version].is_a?(Regexp)
end
abort "match entries must not carry both :regexp and :version: #{combined.inspect}" unless combined.empty?

def product_matched?(matchers, page)
  matchers.any? { |match| page.match?(match[:regexp]) }
end

def version_of(matchers, page)
  matchers.each do |match|
    found = page.match(match[:version])
    return found[1] unless found.nil?
  end
  nil
end

cases = {
  "real 1.7.1 landing" => [LANDING_171, true, "1.7.1"],
  "real 1.7.2 fixed landing" => [LANDING_172, true, "1.7.2"],
  "other product with tagline and action" => [OTHER_PRODUCT, false, nil],
  "tagline only" => [TAGLINE_ONLY, false, nil],
  "action and bootstrap only" => [ACTION_ONLY, false, nil],
  "Chinese title only" => [TITLE_ONLY, false, nil],
  "HTML-escaped documentation sample" => [DOCS_SAMPLE, false, nil],
  "landing without the MCP action" => [MISSING_ACTION, false, nil],
  "landing without a version query" => [NO_VERSION, true, nil],
}

failures = cases.filter_map do |name, (body, expected, expected_version)|
  actual = product_matched?(product_matchers, body)
  actual_version = actual ? version_of(version_matchers, body) : nil
  if actual != expected || actual_version != expected_version
    "#{name}: expected #{expected}/#{expected_version.inspect}, got #{actual}/#{actual_version.inspect}"
  end
end

if failures.empty?
  puts "plugin_data_analysis_agent_check: all #{cases.length} cases passed"
else
  warn failures.join("\n")
  exit 1
end

if ENV.key?("WHATWEB_BINARY")
  require_relative "whatweb_runtime_check"
  check_whatweb_runtime("Data-Analysis-Agent", "data_analysis_agent.rb", cases, plugins_directory)
end
