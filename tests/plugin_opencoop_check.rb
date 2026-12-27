# Behavioral check for the OpenCOOP plugin's landing-page markers.
#
# Usage: ruby plugin_opencoop_check.rb <plugins directory>
# Exits 1 if a genuine OpenCOOP landing does not match or extract its version,
# or a lookalike matches.
#
# When WHATWEB_BINARY is set, each boolean fixture is also replayed through the
# installed WhatWeb runtime (see tests/whatweb_runtime_check.rb).

require_relative "whatweb_plugin_stub"

V14 = <<~HTML
  <!doctype html>
  <html lang="en">
  <head>
    <meta charset="UTF-8" />
    <title>OpenCOOP - Team Collaboration</title>
    <link rel="stylesheet" href="/ui/assets/index.css" />
  </head>
  <body>
    <div id="app">
      <header><span class="brand"><h1>OpenCOOP</h1><span class="version">v1.14.2</span></span></header>
      <p class="loading-text">Initializing OpenCOOP...</p>
    </div>
  </body>
  </html>
HTML

V15 = V14.sub("v1.14.2", "v1.15.0")

BOTH_MARKERS_NO_VERSION = <<~HTML
  <html><head><title>OpenCOOP - Team Collaboration</title></head>
  <body><h1>OpenCOOP</h1><p class="loading-text">Initializing OpenCOOP...</p></body></html>
HTML

TITLE_ONLY = <<~HTML
  <html><head><title>OpenCOOP - Team Collaboration</title></head>
  <body><h1>OpenCOOP</h1><span class="version">v1.14.2</span></body></html>
HTML

MARKER_ONLY = <<~HTML
  <html><head><title>Dashboard</title></head>
  <body><p class="loading-text">Initializing OpenCOOP...</p><span class="version">v1.14.2</span></body></html>
HTML

PROSE_ONLY = <<~HTML
  <html><head><title>Team collaboration tools</title></head>
  <body><p>OpenCOOP is an opencode plugin. Version 1.14.2 is discussed here.</p>
  <span class="version">v1.14.2</span></body></html>
HTML

OTHER_APP = <<~HTML
  <html><head><title>OtherApp - Team Collaboration</title></head>
  <body><h1>OtherApp</h1><span class="version">v9.9.9</span></body></html>
HTML

VERSION_WITHOUT_TITLE = <<~HTML
  <html><head><title>Dashboard</title></head>
  <body><span class="version">v1.14.2</span></body></html>
HTML

plugins_directory = ARGV[0] or abort "usage: ruby plugin_opencoop_check.rb <plugins directory>"
load File.join(plugins_directory, "opencoop.rb")
plugin = Plugin.plugins.fetch(0)
abort "expected plugin name OpenCOOP" unless plugin.name == "OpenCOOP"
abort "expected website https://github.com/Pajand/opencoop" unless plugin.website == "https://github.com/Pajand/opencoop"

# Model WhatWeb's entry matching: a body entry matches on its :regexp, :text, or
# (when neither is present) its :version expression, and the first matching entry
# that captured a version supplies it.
def page_entry_match(match, page)
  return [false, nil] unless match[:search] == "body"
  return [false, nil] if match[:url]

  if match[:regexp].is_a?(Regexp)
    found = page.match(match[:regexp])
    return [true, nil] if found
  end
  if match[:text].is_a?(String)
    return [true, nil] if page.include?(match[:text])
  end
  if match[:version].is_a?(Regexp)
    found = page.match(match[:version])
    return [true, found[1]] if found
  end
  [false, nil]
end

def page_matched?(plugin, page)
  plugin.matches.any? { |match| page_entry_match(match, page)[0] }
end

def page_version(plugin, page)
  plugin.matches.each do |match|
    matched, version = page_entry_match(match, page)
    return version if matched && version
  end
  nil
end

cases = {
  "real OpenCOOP 1.14.2 landing" => [V14, true, "1.14.2"],
  "real OpenCOOP 1.15.0 landing" => [V15, true, "1.15.0"],
  "title and loading markers without a version badge" => [BOTH_MARKERS_NO_VERSION, true, nil],
  "title only, without the loading marker" => [TITLE_ONLY, false, nil],
  "loading marker only, without the title" => [MARKER_ONLY, false, nil],
  "prose mentioning OpenCOOP with an unrelated version" => [PROSE_ONLY, false, nil],
  "another product with the same subtitle and a version" => [OTHER_APP, false, nil],
  "version badge without the OpenCOOP title" => [VERSION_WITHOUT_TITLE, false, nil],
}

failures = cases.filter_map do |name, (page, expected_match, expected_version)|
  actual_match = page_matched?(plugin, page)
  actual_version = page_version(plugin, page)
  next if actual_match == expected_match && actual_version == expected_version

  "#{name}: expected match=#{expected_match} version=#{expected_version.inspect}, got match=#{actual_match} version=#{actual_version.inspect}"
end

if failures.empty?
  puts "plugin_opencoop_check: all #{cases.length} cases passed"
else
  warn failures.join("\n")
  exit 1
end

if ENV.key?("WHATWEB_BINARY")
  require_relative "whatweb_runtime_check"
  check_whatweb_runtime("OpenCOOP", "opencoop.rb", cases, plugins_directory)
end
