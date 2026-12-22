# Behavioral check for the Redis Commander plugin's landing markers.
#
# Usage: ruby plugin_redis_commander_check.rb <plugins directory>
# Exits 1 if a genuine Redis Commander landing does not match or a lookalike does.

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

LANDING = <<~HTML
  <!doctype html>
  <html lang="en">
    <head>
      <meta name="redis-commander-url-prefix" content="" />
      <meta charset="UTF-8" />
      <meta name="viewport" content="width=device-width, initial-scale=1.0" />
      <title>Redis Commander</title>
      <script type="module" crossorigin src="./assets/index.js"></script>
    </head>
    <body><div id="root"></div></body>
  </html>
HTML

PREFIXED_LANDING = LANDING.sub('content=""', 'content="/rc"')
REORDERED = <<~HTML
  <!doctype html><html><head>
  <title>Redis Commander</title>
  <meta content="" name='redis-commander-url-prefix'>
  </head><body><div id="root"></div></body></html>
HTML

TITLE_ONLY = <<~HTML
  <!doctype html><html><head><title>Redis Commander</title></head>
  <body>Redis Commander is a Redis web UI discussed in this article.</body></html>
HTML

META_ONLY = <<~HTML
  <!doctype html><html><head>
  <meta name="redis-commander-url-prefix" content="" />
  <title>Admin console</title></head>
  <body><div id="root"></div></body></html>
HTML

OTHER_PRODUCT = <<~HTML
  <!doctype html><html><head><title>Acme Console</title>
  <meta name="application-name" content="Acme" /></head>
  <body>Redis Commander migration notes only.</body></html>
HTML

plugins_directory = ARGV[0] or abort "usage: ruby plugin_redis_commander_check.rb <plugins directory>"
load File.join(plugins_directory, "redis_commander.rb")

plugin = Plugin.plugins.fetch(0)
abort "expected plugin name Redis Commander" unless plugin.name == "Redis Commander"
regexps = plugin.matches.map { |match| [match[:search], Regexp.new(match[:regexp])] }
abort "expected every match to search the body" unless regexps.all? { |search, _| search == "body" }

matches_any = lambda do |body|
  regexps.any? { |_, regexp| !body.scan(regexp).empty? }
end

cases = {
  "Redis Commander landing" => [LANDING, true],
  "Redis Commander landing with a URL prefix" => [PREFIXED_LANDING, true],
  "Redis Commander landing with reordered meta attributes" => [REORDERED, true],
  "title-only page" => [TITLE_ONLY, false],
  "meta-only page" => [META_ONLY, false],
  "other product with a mention" => [OTHER_PRODUCT, false],
}

failures = cases.filter_map do |name, (body, expected)|
  actual = matches_any.call(body)
  "#{name}: expected #{expected}, got #{actual}" if actual != expected
end

if failures.empty?
  puts "plugin_redis_commander_check: all #{cases.length} cases passed"
else
  warn failures.join("\n")
  exit 1
end
