# Behavioral check for the Langflow plugin's product marker.
#
# Usage: ruby plugin_langflow_check.rb <plugins directory>
# Exits 1 if a genuine Langflow landing does not match, or a lookalike does.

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
  <!doctype html><html lang="en"><head>
  <base href="/" /><meta charset="UTF-8" />
  <link rel="icon" href="/favicon.ico" />
  <title>Langflow</title></head><body id="body"><div id="root"></div></body></html>
HTML

BUILT_LANDING = <<~HTML
  <!doctype html><html lang="en"><head><meta charset="UTF-8">
  <script type="module" crossorigin src="/assets/index-C4m9f1.js"></script>
  <title>Langflow</title></head><body><div id="root"></div></body></html>
HTML

BRANDED_LANDING = <<~HTML
  <!doctype html><html><head><title>Langflow - Acme AI</title></head>
  <body><div id="root"></div></body></html>
HTML

DOCS_TITLE = <<~HTML
  <!doctype html><html><head><title>Langflow documentation</title></head>
  <body><p>Langflow is a low-code builder.</p></body></html>
HTML

BODY_MENTION = <<~HTML
  <!doctype html><html><head><title>Notes</title></head>
  <body><p>This repository wraps Langflow.</p></body></html>
HTML

UNRELATED = <<~HTML
  <!doctype html><html><head><title>FastAPI</title></head>
  <body>hello</body></html>
HTML

plugins_directory = ARGV[0]
load File.join(plugins_directory, "langflow.rb")
plugin = Plugin.plugins.last
body_patterns = plugin.matches
                       .select { |match| match[:search] == "body" }
                       .flat_map { |match| match.values.grep(Regexp) }

def body_matched?(patterns, page)
  patterns.any? { |pattern| page.match?(pattern) }
end

failures = []
failures << "Langflow landing body did not match" unless body_matched?(body_patterns, REAL_LANDING)
failures << "built landing body did not match" unless body_matched?(body_patterns, BUILT_LANDING)
failures << "branded landing body did not match" unless body_matched?(body_patterns, BRANDED_LANDING)
failures << "documentation title matched" if body_matched?(body_patterns, DOCS_TITLE)
failures << "body-only mention matched" if body_matched?(body_patterns, BODY_MENTION)
failures << "unrelated page matched" if body_matched?(body_patterns, UNRELATED)

if failures.empty?
  puts "langflow plugin check passed"
  exit 0
else
  warn failures.join("\n")
  exit 1
end
