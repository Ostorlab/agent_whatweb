# Behavioral check for the MeepleStats plugin's product-specific markers.
#
# Usage: ruby plugin_meeplestats_check.rb <plugins directory>
# Exits 1 if a genuine MeepleStats landing does not match or a lookalike does.

class Plugin
  @plugins = []
  ALLOWED = %i[name authors version description website dorks matches passive aggressive].freeze

  class << self
    attr_reader :plugins

    def define(&block)
      plugin = new
      plugin.instance_eval(&block)
      @plugins << plugin
    end
  end

  ALLOWED.each do |attribute|
    define_method(attribute) do |value = nil|
      instance_variable_set("@#{attribute}", value) unless value.nil?
      instance_variable_get("@#{attribute}")
    end
  end

  def matches(value = nil)
    @matches = value unless value.nil?
    @matches || []
  end

  def method_missing(name, *_args, &_block)
    raise NoMethodError, "unknown WhatWeb Plugin DSL attribute: #{name}"
  end

  def respond_to_missing?(name, _include_private = false)
    ALLOWED.include?(name)
  end
end

MEEPLE_LANDING = <<~HTML
  <!doctype html>
  <html lang="en">
  <head>
    <meta charset="UTF-8" />
    <link rel="icon" type="image/png" href="/icons/icon-192.png" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>MeepleStats</title>
    <link rel="manifest" href="/manifest.webmanifest" />
  </head>
  <body><div id="root"></div></body>
  </html>
HTML

TITLE_ONLY = <<~HTML
  <!doctype html>
  <html lang="en"><head><title>MeepleStats</title></head>
  <body>MeepleStats documentation and a mention of the project</body></html>
HTML

MANIFEST_ONLY = <<~HTML
  <!doctype html>
  <html lang="en"><head><title>Board Game Stats</title>
  <link rel="manifest" href="/manifest.webmanifest" /></head>
  <body>hello</body></html>
HTML

UNRELATED = <<~HTML
  <!doctype html>
  <html lang="en"><head><title>Dashboard</title></head>
  <body>hello</body></html>
HTML

plugins_directory = ARGV[0]
load File.join(plugins_directory, "meeplestats.rb")
plugin = Plugin.plugins.last
body_patterns = plugin.matches
                       .select { |match| match[:search] == "body" }
                       .flat_map { |match| match.values.grep(Regexp) }

def body_matched?(patterns, page)
  patterns.any? { |pattern| page.match?(pattern) }
end

failures = []
failures << "MeepleStats landing body did not match" unless body_matched?(body_patterns, MEEPLE_LANDING)
failures << "title-only lookalike matched" if body_matched?(body_patterns, TITLE_ONLY)
failures << "manifest-only lookalike matched" if body_matched?(body_patterns, MANIFEST_ONLY)
failures << "unrelated landing matched" if body_matched?(body_patterns, UNRELATED)

if failures.empty?
  puts "MeepleStats plugin markers OK"
else
  warn failures.join("\n")
  exit 1
end
