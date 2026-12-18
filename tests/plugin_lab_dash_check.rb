# Behavioral check for the Lab Dash plugin's product-specific markers.
#
# Usage: ruby plugin_lab_dash_check.rb <plugins directory>
# Exits 1 if a genuine Lab Dash landing does not match or a lookalike does.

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

# Verbatim shape of the upstream frontend/index.html served by Express.
LAB_DASH_LANDING = <<~HTML
  <!doctype html>
  <html lang="en">
    <head>
      <meta charset="UTF-8" />
      <meta name="viewport" content="width=device-width, initial-scale=1.0">
      <meta name="theme-color" content="#01081e">
      <link rel="icon" type="image/png" href="/gradient_logo.png" />
      <link rel="apple-touch-icon" href='/apple-touch-icon'>
      <link rel="manifest" href="/manifest.json">
      <title>Lab Dash</title>
    </head>
    <body>
      <div id="root"></div>
      <script type="module" src="/src/main.tsx"></script>
    </body>
  </html>
HTML

VITE_BUILD_LANDING = <<~HTML
  <!doctype html>
  <html lang="en">
    <head>
      <meta charset="UTF-8" />
      <link rel="icon" type="image/png" href="/gradient_logo.png" />
      <title>Lab Dash</title>
      <script type="module" crossorigin src="/assets/index-a1b2c3d4.js"></script>
    </head>
    <body><div id="root"></div></body>
  </html>
HTML

TITLE_ONLY_LOOKALIKE = <<~HTML
  <html><head><title>Lab Dash</title></head><body>Lab Dash notes</body></html>
HTML

ASSET_ONLY_LOOKALIKE = <<~HTML
  <html><head><link rel="manifest" href="/manifest.json"></head>
  <body>Lab Dash documentation</body></html>
HTML

UNRELATED_LOOKALIKE = <<~HTML
  <html><head><link rel="icon" href="/gradient_logo.png">
  <title>Unrelated Dashboard</title></head><body></body></html>
HTML

plugins_directory = ARGV[0]
load File.join(plugins_directory, "lab_dash.rb")
plugin = Plugin.plugins.last
body_patterns = plugin.matches
                       .select { |match| match[:search] == "body" }
                       .map { |match| match[:regexp] }

def body_matched?(patterns, page)
  patterns.any? { |pattern| page.match?(pattern) }
end

failures = []
failures << "plugin name changed" unless plugin.name == "Lab Dash"
failures << "plugin website changed" unless plugin.website == "https://github.com/AnthonyGress/lab-dash"
failures << "Lab Dash landing did not match" unless body_matched?(body_patterns, LAB_DASH_LANDING)
failures << "Vite build landing did not match" unless body_matched?(body_patterns, VITE_BUILD_LANDING)
failures << "title-only lookalike matched" if body_matched?(body_patterns, TITLE_ONLY_LOOKALIKE)
failures << "asset-only lookalike matched" if body_matched?(body_patterns, ASSET_ONLY_LOOKALIKE)
failures << "unrelated page matched" if body_matched?(body_patterns, UNRELATED_LOOKALIKE)

begin
  Plugin.new.instance_eval { websit "https://example.test" }
  failures << "misspelled DSL attribute was accepted"
rescue NoMethodError
  # expected: the stand-in rejects an unknown DSL attribute
end

puts failures
exit(failures.empty? ? 0 : 1)
