# Behavioral check for the Monibuca plugin's landing marker.
#
# Usage: ruby plugin_monibuca_check.rb <plugins directory>
# Exits 1 if a genuine Monibuca landing does not match, or a lookalike does.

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
    define_method(attribute) do |*value, &block|
      if block
        instance_variable_set("@#{attribute}", block)
      elsif !value.empty?
        instance_variable_set("@#{attribute}", value.length == 1 ? value.first : value)
      end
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

# Exact landing rendered by the released m7s_5.1.6_linux_amd64 binary.
REAL = <<~TEXT
  visit:/
  Monibuca Engine v5.0.0 StartTime:2026-12-16 20:00:00 +0000 UTC m=+0.014674339
  Plugin LogRotate Version:dev
  Plugin HLS Version:dev
TEXT

# A deep path is echoed in the first line; the marker does not depend on "/".
DEEP_PATH = <<~TEXT
  visit:/debug/index.html
  Monibuca Engine v5.0.0 StartTime:2026-12-16 20:00:00 +0000 UTC m=+0.014674339
  Plugin LogRotate Version:dev
TEXT

# The engine name alone, without the visit landing, is a documentation mention.
MENTION_ONLY = <<~HTML
  <!doctype html><html><body>
  <p>Monibuca Engine is a Go media server. This page documents it.</p>
  </body></html>
HTML

UNRELATED = <<~HTML
  <!doctype html><html><head><title>Media server</title></head>
  <body><div id="app">Unrelated.</div></body></html>
HTML

# The landing text embedded after a prefix (a documentation render) is not a
# live landing: the marker is anchored to the start of the response.
PREFIXED = <<~HTML
  <!doctype html><html><body><pre>
  visit:/
  Monibuca Engine v5.0.0 StartTime:2026-12-16 20:00:00 +0000 UTC
  Plugin LogRotate Version:dev
  </pre></body></html>
HTML

plugins_directory = ARGV[0]
load File.join(plugins_directory, "monibuca.rb")
plugin = Plugin.plugins.last
product_patterns = plugin.matches
                         .select { |match| (match[:search].nil? || match[:search] == "body") && match[:regexp] }
                         .map { |match| match[:regexp] }

def matched?(patterns, page)
  patterns.any? { |pattern| page.match?(pattern) }
end

FIXTURES = {
  'released landing' => [REAL, true],
  'deep-path landing' => [DEEP_PATH, true],
  'engine mention only' => [MENTION_ONLY, false],
  'unrelated page' => [UNRELATED, false],
  'embedded landing text' => [PREFIXED, false],
}.freeze

failures = FIXTURES.filter_map do |name, (page, expected)|
  actual = matched?(product_patterns, page)
  "#{name}: expected #{expected}, got #{actual}" if actual != expected
end

if failures.empty?
  puts "Monibuca plugin markers OK"
else
  warn failures.join("\n")
  exit 1
end

if ENV.key?("WHATWEB_BINARY")
  require_relative "whatweb_runtime_check"
  plain_text = ['released landing', 'deep-path landing'].freeze
  cases = FIXTURES.to_h do |name, (page, expected)|
    content_type = plain_text.include?(name) ? "text/plain; charset=utf-8" : nil
    [name, [page, expected, nil, 200, content_type]]
  end
  check_whatweb_runtime("Monibuca", "monibuca.rb", cases, plugins_directory)
end
