# Behavioral check for the ChurchCRM plugin's document-title marker.
#
# Usage: ruby plugin_churchcrm_check.rb <plugins directory>
# Exits 1 if a genuine ChurchCRM landing does not match, or a lookalike does.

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

plugins_directory = ARGV[0] or abort "usage: ruby plugin_churchcrm_check.rb <plugins directory>"
load File.join(plugins_directory, "churchcrm.rb")
plugin = Plugin.plugins.last
patterns = plugin.matches.select { |match| match[:regexp].is_a?(Regexp) }.map { |match| match[:regexp] }

# Real renderings of Include/HeaderNotLoggedIn.php: the title prefix is
# constant, the page title after the colon is translated on localized installs.
LOGIN = '<html><head><title>ChurchCRM: Login</title></head><body><h1>Login</h1></body></html>'
SETUP = '<html><head><title>ChurchCRM: Setup</title></head><body>Setup</body></html>'
LOCALIZED_LOGIN = '<html><head><title>ChurchCRM: Connexion</title></head><body>Login</body></html>'

# Lookalikes: a different product, a bare mention, and a similar-but-different
# title prefix must not match.
OTHER_PRODUCT = '<html><head><title>ChurchTools: Login</title></head><body>Login</body></html>'
MY_PREFIX = '<html><head><title>MyChurchCRM: Login</title></head><body>Login</body></html>'
MENTION = '<html><body><p>This page is powered by ChurchCRM.</p></body></html>'
NO_COLON = '<html><head><title>ChurchCRM Login</title></head><body>Login</body></html>'

def matched?(patterns, body)
  patterns.any? { |pattern| body.match?(pattern) }
end

# Four-element tuples match the shared harness: body, expected product,
# expected version, HTTP status. ChurchCRM has no observable release.
cases = {
  'real login page' => [LOGIN, true, nil, 200],
  'real setup page' => [SETUP, true, nil, 200],
  'localized login page' => [LOCALIZED_LOGIN, true, nil, 200],
  'other product login page' => [OTHER_PRODUCT, false, nil, 200],
  'similar title prefix' => [MY_PREFIX, false, nil, 200],
  'page that merely mentions ChurchCRM' => [MENTION, false, nil, 200],
  'title without the colon' => [NO_COLON, false, nil, 200],
}

failures = cases.filter_map do |name, (body, expected)|
  actual = matched?(patterns, body)
  "#{name}: expected #{expected}, got #{actual}" if actual != expected
end
abort failures.join("\n") unless failures.empty?
puts "ChurchCRM: all #{cases.length} marker cases passed"

if ENV.key?("WHATWEB_BINARY")
  require_relative "whatweb_runtime_check"
  check_whatweb_runtime("ChurchCRM", "churchcrm.rb", cases, plugins_directory)
end
