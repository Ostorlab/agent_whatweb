# Behavioral check for the PraisonAIUI plugin's product-specific markers.
#
# Usage: ruby plugin_praisonaiui_check.rb <plugins directory>
# Exits 1 if a genuine PraisonAIUI landing does not match or a lookalike does.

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

PRAISONAIUI_LANDING = <<~HTML
  <!doctype html><html lang="en"><head><meta charset="UTF-8">
  <script id="aiui-canonical-url">(function(){})()</script>
  <script id="aiui-theme-bootstrap">(function(){})()</script>
  <link rel="stylesheet" href="/assets/index.css?v=1">
  <title>PraisonAI Dashboard</title></head><body><div id="root"></div>
  <script src="/plugins/plugin-loader.js?v=1"></script></body></html>
HTML

REORDERED_LANDING = <<~HTML
  <!doctype html><html lang="en"><head>
  <script id='aiui-theme-bootstrap'>(function(){})()</script>
  <script id='aiui-canonical-url'>(function(){})()</script>
  <title>Custom AI console</title></head><body><div id="root"></div></body></html>
HTML

TITLE_ONLY = <<~HTML
  <!doctype html><html><head><title>PraisonAI</title></head>
  <body><h1>PraisonAI documentation</h1></body></html>
HTML

ONE_MARKER = <<~HTML
  <!doctype html><html><head><title>PraisonAI Dashboard</title>
  <script id="aiui-canonical-url">(function(){})()</script></head>
  <body><div id="root"></div></body></html>
HTML

TEXT_MENTION = <<~HTML
  <!doctype html><html><head><title>Notes</title></head>
  <body><p>The page embeds aiui-canonical-url and aiui-theme-bootstrap in prose.</p></body></html>
HTML

UNRELATED = <<~HTML
  <!doctype html><html><head><title>Dashboard</title></head>
  <body>hello</body></html>
HTML

plugins_directory = ARGV[0]
load File.join(plugins_directory, "praisonaiui.rb")
plugin = Plugin.plugins.last
body_patterns = plugin.matches
                       .select { |match| match[:search] == "body" }
                       .flat_map { |match| match.values.grep(Regexp) }

def body_matched?(patterns, page)
  patterns.any? { |pattern| page.match?(pattern) }
end

failures = []
failures << "PraisonAIUI landing body did not match" unless body_matched?(body_patterns, PRAISONAIUI_LANDING)
failures << "reordered landing body did not match" unless body_matched?(body_patterns, REORDERED_LANDING)
failures << "title-only lookalike matched" if body_matched?(body_patterns, TITLE_ONLY)
failures << "single-marker lookalike matched" if body_matched?(body_patterns, ONE_MARKER)
failures << "text-mention lookalike matched" if body_matched?(body_patterns, TEXT_MENTION)
failures << "unrelated page matched" if body_matched?(body_patterns, UNRELATED)

if failures.empty?
  puts "praisonaiui plugin check passed"
  exit 0
else
  warn failures.join("\n")
  exit 1
end
