# Behavioral check for the OpenShift oauth-proxy plugin's product markers.
#
# Usage: ruby plugin_openshift_oauth_proxy_check.rb <plugins directory>
# Exits 1 if the real sign-in document does not match or a lookalike does.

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

SIGNIN = <<~HTML
  <!doctype html><html><head><title>Log In</title></head><body>
  <a class="btn" href="/oauth/start?rd=%2F">Log in with OpenShift</a>
  <footer>Secured with <a href="https://github.com/openshift/oauth-proxy">
  OpenShift oauth-proxy</a></footer></body></html>
HTML

TITLE_ONLY = <<~HTML
  <!doctype html><html><head><title>Log In</title></head>
  <body><h1>Sign in to the platform</h1></body></html>
HTML

UPSTREAM_OAUTH2_PROXY = <<~HTML
  <!doctype html><html><head><title>Sign in</title></head>
  <body><a href="/oauth2/start?rd=%2F">Sign in with Google</a>
  <footer>oauth2-proxy</footer></body></html>
HTML

ONE_MARKER = <<~HTML
  <!doctype html><html><head><title>Log In</title></head>
  <body><a href="/oauth/start">Log in with OpenShift</a></body></html>
HTML

OPENSHIFT_MARKETING = <<~HTML
  <!doctype html><html><head><title>Red Hat OpenShift</title></head>
  <body>OpenShift is a hybrid cloud application platform.</body></html>
HTML

plugins_directory = ARGV[0] or abort "usage: ruby plugin_openshift_oauth_proxy_check.rb <plugins directory>"
load File.join(plugins_directory, "openshift_oauth_proxy.rb")

plugin = Plugin.plugins.fetch(0)
match = plugin.matches.fetch(0)
abort "expected :search => body" unless match[:search] == "body"
regexp = Regexp.new(match[:regexp])
cookie_match = plugin.matches.fetch(1)
abort "expected :search => headers[set-cookie]" unless cookie_match[:search] == "headers[set-cookie]"
cookie_regexp = Regexp.new(cookie_match[:regexp])

cases = {
  "OpenShift oauth-proxy sign-in document" => [SIGNIN, true],
  "title-only sign-in page" => [TITLE_ONLY, false],
  "upstream oauth2-proxy page" => [UPSTREAM_OAUTH2_PROXY, false],
  "one-marker page" => [ONE_MARKER, false],
  "OpenShift marketing page" => [OPENSHIFT_MARKETING, false],
}

failures = cases.filter_map do |name, (body, expected)|
  actual = !body.scan(regexp).empty?
  "#{name}: expected #{expected}, got #{actual}" unless actual == expected
end

cookie_cases = {
  "oauth-proxy CSRF cookie" => ["_oauth_proxy_csrf=abc; Path=/; HttpOnly", true],
  "oauth2-proxy CSRF cookie" => ["_oauth2_proxy_csrf=abc; Path=/; HttpOnly", false],
  "unrelated cookie" => ["_oauth_proxy=abc; Path=/; HttpOnly", false],
}
cookie_cases.each do |name, (value, expected)|
  actual = !value.scan(cookie_regexp).empty?
  failures << "#{name}: expected #{expected}, got #{actual}" unless actual == expected
end

if failures.empty?
  puts "OpenShift oauth-proxy plugin markers OK"
else
  warn failures.join("\n")
  exit 1
end
