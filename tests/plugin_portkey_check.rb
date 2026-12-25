# Behavioral check for the Portkey AI Gateway plugin's product markers.
#
# Usage: ruby plugin_portkey_check.rb <plugins directory>
# Exits 1 if a genuine response does not match or a lookalike does.

require_relative "whatweb_plugin_stub"

plugins_directory = ARGV[0]
load File.join(plugins_directory, "portkey.rb")
plugin = Plugin.plugins.last

failures = []
failures << "plugin must define exactly two matches" unless plugin.matches.length == 2

root_match = plugin.matches[0]
title_match = plugin.matches[1]
failures << "root match must search the body" unless root_match && root_match[:search] == "body"
failures << "title match must search the body" unless title_match && title_match[:search] == "body"

[
  "AI Gateway says hey!",
  " AI Gateway says hey! \n",
].each do |body|
  failures << "real root body did not match: #{body.inspect}" unless root_match && root_match[:regexp].match?(body)
end

[
  "<title>Portkey AI Gateway</title>",
  "<title lang=\"en\">Portkey AI Gateway</title>",
  "<title>PORTKEY AI GATEWAY</title>",
].each do |page|
  failures << "real UI title did not match: #{page.inspect}" unless title_match && title_match[:regexp].match?(page)
end

root_lookalikes = [
  "AI Gateway",
  "AI Gateway says hi!",
  "AI Gateway says hey! welcome",
  "<html><body>AI Gateway says hey!</body></html>",
  "Portkey AI Gateway",
]
root_lookalikes.each do |body|
  failures << "root lookalike matched: #{body.inspect}" if root_match && root_match[:regexp].match?(body)
end

title_lookalikes = [
  "<html><head><title>Portkey</title></head></html>",
  "<html><head><title>AI Gateway</title></head></html>",
  "<html><body>Portkey AI Gateway is mentioned here</body></html>",
]
title_lookalikes.each do |page|
  failures << "title lookalike matched: #{page.inspect}" if title_match && title_match[:regexp].match?(page)
end

failures << "plugin name is not the canonical product name" if plugin.name != "Portkey AI Gateway"

if failures.empty?
  puts "Portkey AI Gateway plugin markers OK"
else
  warn failures.join("\n")
  exit 1
end

# Exercise the installed WhatWeb runtime when integration checks are enabled.
if ENV.key?("WHATWEB_BINARY")
  require_relative "whatweb_runtime_check"
  cases = {
    "constant root body" => ["AI Gateway says hey!", true, nil],
    "local UI title" => ["<title>Portkey AI Gateway</title>", true, nil],
    "root lookalike" => ["AI Gateway says hi!", false, nil],
    "title lookalike" => ["<title>Portkey</title>", false, nil],
  }
  check_whatweb_runtime("Portkey AI Gateway", "portkey.rb", cases, plugins_directory)
end
