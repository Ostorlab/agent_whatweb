# Behavioral check for the Vite plugin's product markers.
#
# Usage: ruby plugin_vite_check.rb <plugins directory>
# Exits 1 if a genuine Vite dev-server landing does not match, or a lookalike does.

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

REAL_LANDING = <<~HTML
  <!DOCTYPE html>
  <html><head>
    <script type="module" src="/@vite/client"></script>
    <title>Vite + Vue</title>
  </head><body><div id="app"></div><script type="module" src="/src/main.js"></script></body></html>
HTML

BASE_PATH = <<~HTML
  <!doctype html><html><head><script type="module" src="/base/@vite/client"></script></head><body></body></html>
HTML

REORDERED = <<~HTML
  <!doctype html><html><head><script src="/@vite/client" type="module"></script></head><body></body></html>
HTML

SINGLE_QUOTES = <<~HTML
  <!doctype html><html><head><script type='module' src='/@vite/client'></script></head><body></body></html>
HTML

NO_TYPE = '<!doctype html><html><head><script src="/@vite/client"></script></head><body></body></html>'
WRONG_PATH = '<!doctype html><html><head><script type="module" src="/assets/vite/client.js"></script></head><body></body></html>'
TEXT_MENTION = '<!doctype html><html><head><title>Docs</title></head><body><p>Use /@vite/client during development.</p></body></html>'
PRODUCTION = '<!doctype html><html><head><script type="module" src="/assets/index-abc.js"></script></head><body></body></html>'
NEXTJS = '<!doctype html><html><head><script src="/_next/static/chunks/main.js"></script></head><body></body></html>'
DATA_ATTRIBUTES = '<script data-type="module" data-src="/@vite/client"></script>'
COLON_SRC = '<script type="module" :src="/@vite/client"></script>'

plugins_directory = ARGV[0] or abort "usage: ruby plugin_vite_check.rb <plugins directory>"
load File.join(plugins_directory, "vite.rb")

plugin = Plugin.plugins.fetch(0)
body_match = plugin.matches.find { |match| match[:search] == "body" }
abort "expected a body match" if body_match.nil?

regexp = body_match[:regexp]

dot = ->(value) { value.match?(regexp) }

[[REAL_LANDING, true], [BASE_PATH, true], [REORDERED, true], [SINGLE_QUOTES, true],
 [NO_TYPE, false], [WRONG_PATH, false], [TEXT_MENTION, false], [PRODUCTION, false],
 [NEXTJS, false], [DATA_ATTRIBUTES, false], [COLON_SRC, false]].each do |body, expected|
  actual = dot.call(body)
  abort "expected #{expected} for #{body[0, 80].inspect}, got #{actual}" if actual != expected
end
