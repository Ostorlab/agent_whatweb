# Behavioral checks for the Horilla login fingerprint marker conjunction.
# Usage: ruby plugin_horilla_check.rb <plugins directory>

class Plugin
  @plugins = []
  class << self
    attr_reader :plugins
    def define(&block)
      plugin = new
      plugin.instance_eval(&block)
      @plugins << plugin
    end
  end
  def matches(value = nil)
    @matches = value unless value.nil?
    @matches || []
  end
  def method_missing(*_args); end
end
plugins_directory = ARGV.fetch(0)
load File.join(plugins_directory, 'horilla.rb')
regex = Plugin.plugins.fetch(0).matches.fetch(0).fetch(:regexp)
cases = {
  'theme and form' => ['<form id="passwordLoginForm"><div class="oh-onboarding-card"></div></form>', true],
  'logo before form' => ["<img alt='Horilla'>\n<form id='passwordLoginForm'></form>", true],
  'multiline theme and form' => ["<div class=\"oh-onboarding-card\">\n<form id=\"passwordLoginForm\">\n</form></div>", true],
  'case-insensitive markers' => ['<FORM ID="PASSWORDLOGINFORM"><IMG ALT="HORILLA"></FORM>', true],
  'form-only lookalike' => ['<form id="passwordLoginForm"><img alt="Other"></form>', false],
  'logo-only page' => ['<img alt="Horilla"><p>Welcome</p>', false],
  'theme-only page' => ['<div class="oh-onboarding-card">Welcome</div>', false],
  'other product' => ['<form id="loginForm"><img alt="Other"></form>', false],
}
failures = cases.filter_map do |name, (body, expected)|
  actual = !body.scan(regex).empty?
  "#{name}: expected #{expected}, got #{actual}" if actual != expected
end
abort failures.join("\n") unless failures.empty?
puts "horilla: #{cases.size} cases passed"

# Exercise the installed WhatWeb runtime when integration checks are enabled.
if ENV.key?("WHATWEB_BINARY")
  require_relative "whatweb_runtime_check"
  check_whatweb_runtime("Horilla", "horilla.rb", cases, plugins_directory)
end
