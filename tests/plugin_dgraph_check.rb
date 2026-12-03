# Behavioral check for the Dgraph plugin's product marker.
#
# Usage: ruby plugin_dgraph_check.rb <plugins directory>
# Exits 1 if a genuine Dgraph Alpha landing does not match, or a lookalike does.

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
  <!doctype html><html><body>Dgraph browser is available for running separately using the dgraph-ratel binary</body></html>
HTML

LOWERCASE_LANDING = <<~HTML
  <html><body>dgraph browser is available for running separately using the dgraph-ratel binary</body></html>
HTML

DOCS_PAGE = <<~HTML
  <!doctype html><html><head><title>Dgraph documentation</title></head>
  <body><p>Dgraph is a distributed graph database with GraphQL support.</p></body></html>
HTML

PROSE_MENTION = <<~HTML
  <!doctype html><html><head><title>Notes</title></head>
  <body><p>This page mentions the Dgraph browser and dgraph-ratel binary in prose only.</p></body></html>
HTML

UNRELATED = <<~HTML
  <!doctype html><html><head><title>Dashboard</title></head>
  <body>hello</body></html>
HTML

plugins_directory = ARGV[0]
load File.join(plugins_directory, "dgraph.rb")
plugin = Plugin.plugins.last
body_patterns = plugin.matches
                       .select { |match| match[:search] == "body" }
                       .flat_map { |match| match.values.grep(Regexp) }

def body_matched?(patterns, page)
  patterns.any? { |pattern| page.match?(pattern) }
end

failures = []
failures << "Dgraph Alpha landing body did not match" unless body_matched?(body_patterns, REAL_LANDING)
failures << "lowercase Dgraph landing body did not match" unless body_matched?(body_patterns, LOWERCASE_LANDING)
failures << "Dgraph documentation page matched" if body_matched?(body_patterns, DOCS_PAGE)
failures << "prose mention matched" if body_matched?(body_patterns, PROSE_MENTION)
failures << "unrelated page matched" if body_matched?(body_patterns, UNRELATED)

if failures.empty?
  puts "dgraph plugin check passed"
  exit 0
else
  warn failures.join("\n")
  exit 1
end
