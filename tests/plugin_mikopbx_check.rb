# Behavioral check for the MikoPBX plugin's login-page match and release.
#
# Usage: ruby plugin_mikopbx_check.rb <plugins directory>
# Exits 1 if a real MikoPBX administration login page does not match, a
# lookalike matches, or the release is not read. When WHATWEB_BINARY is set,
# the fixtures are also run through the real WhatWeb runtime.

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

plugins_directory = ARGV[0]
fixtures_directory = File.join(__dir__, "fixtures", "mikopbx")
load File.join(plugins_directory, "mikopbx.rb")
plugin = Plugin.plugins.last

product_match = plugin.matches.find { |candidate| candidate[:name] == "MikoPBX login landing" }
version_match = plugin.matches.find { |candidate| candidate[:name] == "MikoPBX login release" }
product_regexp = product_match && product_match[:regexp]
version_regexp = version_match && version_match[:regexp]

failures = []
failures << "plugin name is not MikoPBX" unless plugin.name == "MikoPBX"
failures << "plugin website is wrong" unless plugin.website == "https://www.mikopbx.com/"
failures << "plugin has no Ostorlab author" unless Array(plugin.authors).include?("Ostorlab")
failures << "no product body match" if product_regexp.nil?
failures << "no version body match" if version_regexp.nil?
failures << "version match has no capture" unless version_match && version_match[:version].is_a?(Regexp)

real_111 = File.read(File.join(fixtures_directory, "login-2026.11.1.html"))
real_1229 = File.read(File.join(fixtures_directory, "login-2026.12.29.html"))
error_page = <<~HTML
  <!DOCTYPE html>
  <html lang="en"><head><meta charset="utf-8"><title>500 Internal Server Error</title></head>
  <body><main><h1>500</h1><p>Internal Server Error</p></main></body></html>
HTML
generic_login = <<~HTML
  <html><head><title>Sign in</title><script>var globalPBXVersion = '2026.11.1';</script></head>
  <body><img src="/assets/logo.svg" id="login-logo"/></body></html>
HTML
docs_page = <<~HTML
  <html><head><title>Documentation</title></head><body>
  <p>Place logo-mikopbx.svg in /admin-cabinet/assets/img/.</p>
  <p>var globalPBXVersion = '2026.11.1';</p></body></html>
HTML
id_before_src = <<~HTML
  <html><head><script>var globalPBXVersion = '2026.6.34';</script></head><body>
  <img id="login-logo" class="ui image" src="/admin-cabinet/assets/img/logo-mikopbx.svg"/></body></html>
HTML
no_version = <<~HTML
  <html><head><title>MikoPBX|Authorization</title></head><body>
  <img class="ui image" src="/admin-cabinet/assets/img/logo-mikopbx.svg" id="login-logo"/></body></html>
HTML

# name => [body, expected product match, expected version].
product_cases = {
  "real 2026.11.1 login" => [real_111, true, "2026.11.1"],
  "real 2026.12.29 login" => [real_1229, true, "2026.12.29"],
  "500 error page" => [error_page, false, nil],
  "generic login with another logo" => [generic_login, false, nil],
  "documentation page mentioning the logo" => [docs_page, false, nil],
  "id before src login" => [id_before_src, true, "2026.6.34"],
  "login without a release" => [no_version, true, nil],
}

if product_regexp && version_regexp
  product_cases.each do |name, (body, expected_product, expected_version)|
    actual_product = body.match?(product_regexp) || body.match?(version_regexp)
    failures << "#{name}: expected product #{expected_product}, got #{actual_product}" if actual_product != expected_product
    found = body.match(version_regexp)
    actual_version = found && found[1]
    failures << "#{name}: expected version #{expected_version.inspect}, got #{actual_version.inspect}" if actual_version != expected_version
  end
end

require "tempfile"

Tempfile.create(["mikopbx_misspelled", ".rb"]) do |broken_plugin|
  broken_plugin.write(<<~RUBY)
    Plugin.define do
      name "Broken"
      websit "https://example.test"
    end
  RUBY
  broken_plugin.flush
  begin
    load broken_plugin.path
    failures << "misspelled DSL attribute in a plugin was accepted"
  rescue NoMethodError
    # expected: loading a plugin with an unknown DSL attribute fails
  end
end

abort failures.join("\n") unless failures.empty?
puts "mikopbx: all #{product_cases.length} login cases passed"

if ENV.key?("WHATWEB_BINARY")
  require_relative "whatweb_runtime_check"
  runtime_cases = product_cases.to_h do |name, (body, expected_product, expected_version)|
    [name, [body, expected_product, expected_version, 200]]
  end
  check_whatweb_runtime("MikoPBX", "mikopbx.rb", runtime_cases, plugins_directory)
end
