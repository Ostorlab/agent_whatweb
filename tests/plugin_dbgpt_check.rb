# Behavioral check for the DB-GPT plugin's product markers.
#
# Usage: ruby plugin_dbgpt_check.rb <plugins directory>
# Exits 1 if a genuine DB-GPT landing does not match, or a lookalike does.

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

DBGPT_083 = <<~HTML
  <!DOCTYPE html><html lang="en"><head><meta charSet="utf-8" data-next-head=""/>
  <meta name="viewport" content="width=device-width" data-next-head=""/>
  <link rel="icon" href="/favicon.ico"/>
  <meta name="description" content="Revolutionizing Database Interactions with Private LLM Technology"/>
  <meta property="og:description" content="eosphoros-ai"/>
  <meta property="og:title" content="DB-GPT"/>
  <link rel="stylesheet" href="/_next/static/css/c358143f21809994.css"/>
  </head><body><div id="__next"><div></div></div>
  <img alt="DB-GPT" src="/LOGO_1.png"/>
  <script id="__NEXT_DATA__" type="application/json">{"page":"/"}</script>
  </body></html>
HTML

DBGPT_082 = <<~HTML
  <!DOCTYPE html><html lang="en"><head><meta charSet="utf-8"/>
  <meta name="viewport" content="width=device-width"/>
  <link rel="icon" href="/favicon.ico"/>
  <meta name="description" content="Revolutionizing Database Interactions with Private LLM Technology"/>
  <meta property="og:site_name" content="dbgpt.site"/>
  <meta property="og:description" content="eosphoros-ai"/>
  <meta property="og:title" content="DB-GPT"/>
  <link rel="stylesheet" href="/_next/static/css/3217d2d9c8c6f05d.css"/>
  </head><body><div id="__next"><img alt="DB-GPT" src="/LOGO_1.png"/></div></body></html>
HTML

GENERIC_NEXT = <<~HTML
  <!DOCTYPE html><html><head><meta charSet="utf-8"/>
  <meta name="description" content="A generic Next.js console"/>
  <meta property="og:title" content="Console"/>
  <link rel="icon" href="/favicon.ico"/>
  </head><body><div id="__next"></div><script src="/_next/static/chunks/main.js"></script></body></html>
HTML

MENTION = <<~HTML
  <!DOCTYPE html><html><head><meta name="description" content="A blog about AI"/>
  <meta property="og:title" content="Blog"/></head>
  <body><h1>Comparing DB-GPT and other tools</h1>
  <p>This page mentions DB-GPT but is not its console.</p></body></html>
HTML

OTHER_DESCRIPTION = <<~HTML
  <!DOCTYPE html><html><head>
  <meta name="description" content="Some other AI console"/>
  <meta property="og:title" content="DB-GPT"/>
  </head><body><img alt="DB-GPT" src="/LOGO_1.png"/></body></html>
HTML

plugins_directory = ARGV[0] or abort "usage: ruby plugin_dbgpt_check.rb <plugins directory>"
load File.join(plugins_directory, "dbgpt.rb")

plugin = Plugin.plugins.fetch(0)
matches = plugin.matches.select { |match| match[:search] == "body" }
abort "expected the DB-GPT body matches" if matches.length < 2

regexps = matches.map { |match| Regexp.new(match[:regexp]) }
abort "expected no version matcher" unless matches.all? { |match| match[:version].nil? }

cases = {
  "0.8.3 web console landing" => [DBGPT_083, true],
  "0.8.2 old_web console landing" => [DBGPT_082, true],
  "generic Next.js console" => [GENERIC_NEXT, false],
  "page that only mentions DB-GPT" => [MENTION, false],
  "DB-GPT branding without the product description" => [OTHER_DESCRIPTION, false],
}

failures = cases.filter_map do |name, (body, expected)|
  actual = regexps.any? { |regexp| body.match?(regexp) }
  "#{name}: expected #{expected}, got #{actual}" if actual != expected
end

if failures.empty?
  puts "plugin_dbgpt_check: all #{cases.length} cases passed"
else
  warn failures.join("\n")
  exit 1
end
