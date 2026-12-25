# Behavioral check for the HarnessRouter console plugin's product markers.
#
# Usage: ruby plugin_harnessrouter_check.rb <plugins directory>
# Exits 1 if a genuine console page does not match or a lookalike matches.

require_relative "whatweb_plugin_stub"

plugins_directory = ARGV[0]
load File.join(plugins_directory, "harnessrouter.rb")
plugin = Plugin.plugins.last

failures = []
failures << "plugin must define exactly two matches" unless plugin.matches.length == 2

title_match = plugin.matches[0]
meta_match = plugin.matches[1]
failures << "title match must search the body" unless title_match && title_match[:search] == "body"
failures << "meta match must search the body" unless meta_match && meta_match[:search] == "body"

# The shipped 0.44.4 login page markers, including the attribute order Next.js
# emits for the application-name meta.
real_page = <<~HTML
  <html><head>
  <title>HarnessRouter: one API for every coding agent</title>
  <meta name="description" content="Run coding agents like Codex, Claude Code and Hermes on your own machine, with your own keys."/>
  <meta name="application-name" content="HarnessRouter"/>
  </head><body>sign in</body></html>
HTML

[
  "<title>HarnessRouter: one API for every coding agent</title>",
  "<title lang=\"en\">HarnessRouter: one API for every coding agent</title>",
  "<TITLE>harnessrouter: one api for every coding agent</TITLE>",
].each do |page|
  failures << "real console title did not match: #{page.inspect}" unless title_match && title_match[:regexp].match?(page)
end

[
  '<meta name="application-name" content="HarnessRouter"/>',
  "<meta name='application-name' content='HarnessRouter'>",
  '<meta content="HarnessRouter" name="application-name">',
].each do |page|
  failures << "real application-name meta did not match: #{page.inspect}" unless meta_match && meta_match[:regexp].match?(page)
end

failures << "shipped login page did not match the title" unless title_match && title_match[:regexp].match?(real_page)
failures << "shipped login page did not match the meta" unless meta_match && meta_match[:regexp].match?(real_page)

title_lookalikes = [
  "<html><head><title>HarnessRouter</title></head></html>",
  "<html><head><title>HarnessRouter: one API</title></head></html>",
  "<html><body>HarnessRouter: one API for every coding agent</body></html>",
  "<html><head><title>One API for every coding agent</title></head></html>",
]
title_lookalikes.each do |page|
  failures << "title lookalike matched: #{page.inspect}" if title_match && title_match[:regexp].match?(page)
end

meta_lookalikes = [
  '<meta name="application-name" content="HarnessRouter Cloud"/>',
  '<meta name="application-name" content="OtherRouter"/>',
  '<meta name="generator" content="HarnessRouter"/>',
  '<meta data-name="application-name" content="HarnessRouter"/>',
  '<meta name="application-name" data-content="HarnessRouter"/>',
  "<html><body>application-name HarnessRouter</body></html>",
]
meta_lookalikes.each do |page|
  failures << "meta lookalike matched: #{page.inspect}" if meta_match && meta_match[:regexp].match?(page)
end

failures << "plugin name is not the canonical product name" if plugin.name != "HarnessRouter"

if failures.empty?
  puts "HarnessRouter plugin markers OK"
else
  warn failures.join("\n")
  exit 1
end

# Exercise the installed WhatWeb runtime when integration checks are enabled.
if ENV.key?("WHATWEB_BINARY")
  require_relative "whatweb_runtime_check"
  cases = {
    "console login page" => [real_page, true, nil],
    "console title only" => ["<title>HarnessRouter: one API for every coding agent</title>", true, nil],
    "application name only" => ['<meta name="application-name" content="HarnessRouter"/>', true, nil],
    "generic title" => ["<title>HarnessRouter</title>", false, nil],
    "generic page" => ["<html><body>hello</body></html>", false, nil],
  }
  check_whatweb_runtime("HarnessRouter", "harnessrouter.rb", cases, plugins_directory)
end
