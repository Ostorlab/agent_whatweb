# Behavioral check for the OpenL Studio landing markers.
#
# Usage: ruby plugin_openl_studio_check.rb <plugins directory>
# Exits 1 if a genuine OpenL Studio landing does not match, or a lookalike
# does.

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
load File.join(plugins_directory, "openl_studio.rb")
plugin = Plugin.plugins.last
match = plugin.matches.find { |candidate| candidate[:search] == "body" }

failures = []
failures << "no body match" if match.nil?

if match
  regexp = match[:regexp]
  failures << "no regexp" if regexp.nil?

  if regexp
    jsf_landing = "<title>OpenL Studio\n</title>" \
                  "<a href=\"https://github.com/openl-tablets/openl-tablets/issues/\">" \
                  "OpenL Tablets</a>"
    spa_landing = "<title>OpenL Studio</title>" \
                  "<meta name=\"description\" content=\"For creation, editing, " \
                  "testing and deploying of OpenL Tablets rules\"/>"
    hyphenated = "<title>OpenL Studio</title><body>OpenL-Tablets</body>"

    failures << "JSF landing did not match" unless regexp.match?(jsf_landing)
    failures << "SPA landing did not match" unless regexp.match?(spa_landing)
    failures << "hyphenated product did not match" unless regexp.match?(hyphenated)
    failures << "marker-before-title landing did not match" unless regexp.match?(
      '<meta name="description" content="OpenL Tablets rules"><title>OpenL Studio</title>'
    )

    failures << "title-only lookalike matched" if regexp.match?(
      "<title>OpenL Studio</title><body>Welcome</body>"
    )
    failures << "product-only lookalike matched" if regexp.match?(
      "<title>Rules engine</title><body>OpenL Tablets</body>"
    )
    failures << "article mentioning both products matched" if regexp.match?(
      "<title>Rules engine comparison</title><body>OpenL Studio is part of OpenL Tablets.</body>"
    )
    failures << "non-product title matched" if regexp.match?(
      "<title>OpenL Studio tutorial</title><body>OpenL Tablets</body>"
    )
    failures << "other product matched" if regexp.match?(
      "<title>Other app</title><body>hello</body>"
    )
  end
end

begin
  Plugin.new.instance_eval { websit "https://example.test" }
  failures << "misspelled DSL attribute was accepted"
rescue NoMethodError
  # expected: the stand-in rejects an unknown DSL attribute
end

puts failures
exit(failures.empty? ? 0 : 1)
