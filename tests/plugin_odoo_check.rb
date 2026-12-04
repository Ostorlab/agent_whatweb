# Behavioral check for the Odoo plugin's product markers.
#
# Usage: ruby plugin_odoo_check.rb <plugins directory>
# Exits 1 if a genuine Odoo page does not match, or a lookalike does.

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

SELECTOR_PAGE = <<~HTML
  <!doctype html><html><head><title>Odoo</title></head><body>
  <div class="col-lg-6 offset-lg-3 o_database_list">
    <a href="/odoo?db=odoo">odoo</a>
  </div></body></html>
HTML

LOGIN_PAGE = <<~HTML
  <!doctype html><html><head><title>Odoo</title></head><body>
  <form role="form" method="post" class="oe_login_form d-none" action="/web/login"></form>
  <script>odoo.__session_info__ = {"is_public": true, "uid": null};</script>
  </body></html>
HTML

GENERATOR_PAGE = <<~HTML
  <!doctype html><html><head>
  <meta name="generator" content="Odoo"/>
  <title>Dashboard</title></head><body></body></html>
HTML

TITLE_ONLY = <<~HTML
  <!doctype html><html><head><title>Odoo</title></head>
  <body><p>Odoo is an open-source ERP.</p></body></html>
HTML

PROSE_MENTION = <<~HTML
  <!doctype html><html><head><title>Integration notes</title></head>
  <body><p>This service imports data from Odoo.</p></body></html>
HTML

UNRELATED = <<~HTML
  <!doctype html><html><head><title>Acme ERP</title></head>
  <body><p>Welcome to Acme ERP.</p></body></html>
HTML

plugins_directory = ARGV[0]
load File.join(plugins_directory, "odoo.rb")
plugin = Plugin.plugins.last
body_patterns = plugin.matches
                       .select { |match| match[:search] == "body" }
                       .flat_map { |match| match.values.grep(Regexp) }

def body_matched?(patterns, page)
  patterns.any? { |pattern| page.match?(pattern) }
end

failures = []
failures << "Odoo selector page did not match" unless body_matched?(body_patterns, SELECTOR_PAGE)
failures << "Odoo login page did not match" unless body_matched?(body_patterns, LOGIN_PAGE)
failures << "Odoo generator page did not match" unless body_matched?(body_patterns, GENERATOR_PAGE)
failures << "Odoo title-only page matched" if body_matched?(body_patterns, TITLE_ONLY)
failures << "prose mention matched" if body_matched?(body_patterns, PROSE_MENTION)
failures << "unrelated page matched" if body_matched?(body_patterns, UNRELATED)

if failures.empty?
  puts "odoo plugin check passed"
  exit 0
else
  warn failures.join("\n")
  exit 1
end
