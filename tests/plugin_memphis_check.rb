# Behavioral check for the Memphis plugin's product markers.
#
# Usage: ruby plugin_memphis_check.rb <plugins directory>
# Exits 1 if a genuine Memphis console landing does not match, or a lookalike
# does.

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
    raise NoMethodError, "unknown WhatWeb Plugin DSL attribute: #{name}" unless ALLOWED.include?(name)

    nil
  end

  def respond_to_missing?(name, _include_private = false)
    ALLOWED.include?(name)
  end
end

MEMPHIS_144 = <<~HTML
  <!doctype html><html lang="en"><head><meta charset="utf-8"/>
  <link rel="icon" href="/favicon.ico"/>
  <meta name="viewport" content="width=device-width,initial-scale=1"/>
  <meta name="theme-color" content="#000000"/>
  <meta name="description" content="Memphis.dev console is designed to simplify your work and give you a graphical user interface for controlling your stations, security, integrations, and observing your data and other vital metrics"/>
  <link rel="manifest" href="/manifest.json"/>
  <title>Memphis.dev Console</title></head>
  <body><div id="root"></div><script src="/static/js/main.js"></script></body></html>
HTML

MEMPHIS_143 = <<~HTML
  <!doctype html><html lang="en"><head><meta charset="utf-8"/>
  <meta name="description" content="Memphis.dev console is designed to simplify your work and give you a graphical user interface for controlling your stations"/>
  <title>Memphis.dev Console</title></head>
  <body><div id="root"></div></body></html>
HTML

GENERIC_CONSOLE = <<~HTML
  <!doctype html><html><head><title>Generic Console</title>
  <meta name="description" content="A generic administration console"/>
  </head><body><div id="root"></div></body></html>
HTML

BLOG_MENTION = <<~HTML
  <!doctype html><html><head><title>Comparing message brokers</title>
  <meta name="description" content="A blog about brokers"/>
  </head><body><h1>Memphis.dev console review</h1>
  <p>This page mentions the Memphis.dev console but is not the product.</p></body></html>
HTML

REVIEW_TITLE = <<~HTML
  <!doctype html><html><head><title>Memphis.dev Console review</title>
  <meta name="description" content="A review"/>
  </head><body><div>article</div></body></html>
HTML

plugins_directory = ARGV[0] or abort "usage: ruby plugin_memphis_check.rb <plugins directory>"
load File.join(plugins_directory, "memphis.rb")

plugin = Plugin.plugins.fetch(0)
matches = plugin.matches.select { |match| match[:search] == "body" }
abort "expected the Memphis body matches" if matches.length < 2

regexps = matches.map { |match| Regexp.new(match[:regexp]) }
abort "expected no version matcher" unless matches.all? { |match| match[:version].nil? }

cases = {
  "Memphis 1.4.4 console landing" => [MEMPHIS_144, true],
  "Memphis 1.4.3 console landing" => [MEMPHIS_143, true],
  "generic console" => [GENERIC_CONSOLE, false],
  "page that only mentions Memphis.dev" => [BLOG_MENTION, false],
  "article titled Memphis.dev Console review" => [REVIEW_TITLE, false],
}

failures = cases.filter_map do |name, (body, expected)|
  actual = regexps.any? { |regexp| body.match?(regexp) }
  "#{name}: expected #{expected}, got #{actual}" if actual != expected
end

if failures.empty?
  puts "plugin_memphis_check: all #{cases.length} cases passed"
else
  warn failures.join("\n")
  exit 1
end
