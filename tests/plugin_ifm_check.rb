# Behavioral check for the IFM landing markers.
#
# Usage: ruby plugin_ifm_check.rb <plugins directory>
# Exits 1 if a genuine IFM landing does not match or a lookalike matches.

require_relative "whatweb_plugin_stub"

# Mirrors the compiled 4.1.2/4.2.0 landing: the mount element is printed
# first and the large inline bundle follows it.
PRODUCT_LANDING = <<~HTML
  <!DOCTYPE HTML>
  <html lang="en">
    <head>
      <title>IFM - improved file manager</title>
      <meta charset="utf-8">
      <meta http-equiv="X-UA-Compatible" content="IE=edge">
      <meta name="viewport" content="user-scalable=no, width=device-width, initial-scale=1.0">
      <style>body{margin:0}</style>
    </head><body><div id="ifm"></div>
      <script>/* large inline bundle */</script>
    </body>
  </html>
HTML

PRODUCT_LANDING_SINGLE_QUOTES = <<~HTML
  <!doctype html><html><head>
    <title>IFM - improved file manager</title>
  </head><body><div id='ifm'></div></body></html>
HTML

OTHER_TITLE = <<~HTML
  <!doctype html><html><head>
    <title>IFM - improved document manager</title>
  </head><body><div id="ifm"></div></body></html>
HTML

TITLE_ONLY = <<~HTML
  <!doctype html><html><head>
    <title>IFM - improved file manager</title>
  </head><body><h1>IFM documentation</h1><p>Download the file manager.</p></body></html>
HTML

MOUNT_ONLY = <<~HTML
  <!doctype html><html><head><title>Acme File Manager</title></head>
  <body><div id="ifm"></div></body></html>
HTML

OTHER_PRODUCT = <<~HTML
  <!doctype html><html><head><title>FileVista</title></head>
  <body><div id="content"></div></body></html>
HTML

plugins_directory = ARGV[0] or abort "usage: ruby plugin_ifm_check.rb <plugins directory>"
load File.join(plugins_directory, "ifm.rb")

plugin = Plugin.plugins.fetch(0)
abort "expected plugin name IFM" unless plugin.name == "IFM"
abort "expected website https://github.com/misterunknown/ifm" unless plugin.website == "https://github.com/misterunknown/ifm"

match = plugin.matches.fetch(0)
abort "expected :search => body" unless match[:search] == "body"
regexp = Regexp.new(match[:regexp])

def matches?(regexp, document)
  document.match?(regexp)
end

abort "genuine 4.1.2/4.2.0 landing did not match" unless matches?(regexp, PRODUCT_LANDING)
abort "single-quoted mount element did not match" unless matches?(regexp, PRODUCT_LANDING_SINGLE_QUOTES)

[
  ["different title", OTHER_TITLE],
  ["title only", TITLE_ONLY],
  ["mount element only", MOUNT_ONLY],
  ["other product", OTHER_PRODUCT],
].each do |label, document|
  abort "#{label} lookalike matched" if matches?(regexp, document)
end

puts "IFM plugin matches the product landing and rejects every lookalike"
