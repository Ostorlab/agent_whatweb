# Behavioral check for the SeaweedFS plugin's Server-header release match and
# Filer title marker.
#
# Usage: ruby plugin_seaweedfs_check.rb <plugins directory>
# Exits 1 if a genuine SeaweedFS landing does not match and extract the
# release, or a lookalike header/title does.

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
load File.join(plugins_directory, "seaweedfs.rb")
plugin = Plugin.plugins.last
server_match = plugin.matches.find { |candidate| candidate[:search] == "headers[server]" }
title_match = plugin.matches.find { |candidate| candidate[:search] == "body" }

failures = []
failures << "no headers[server] match" if server_match.nil?
failures << "no body title match" if title_match.nil?

if server_match
  product_regexp = server_match[:regexp]
  failures << "no product regexp" if product_regexp.nil?
  if product_regexp
    failures << "SeaweedFS 30GB 4.45 did not match the product regexp" if product_regexp.match("SeaweedFS 30GB 4.45").nil?
    failures << "nginx Server header matched the product regexp" if product_regexp.match?("nginx/1.27.0")
    failures << "custom server matched the product regexp" if product_regexp.match?("MyCustomServer")
  end

  regexp = server_match[:version]
  failures << "no version regexp" if regexp.nil?

  if regexp
    sized = regexp.match("SeaweedFS 30GB 4.45")
    failures << "SeaweedFS 30GB 4.45 did not match" if sized.nil?
    failures << "SeaweedFS 30GB 4.45 release was #{sized[1].inspect}" if sized && sized[1] != "4.45"

    plain = regexp.match("SeaweedFS 4.46")
    failures << "SeaweedFS 4.46 did not match" if plain.nil?
    failures << "SeaweedFS 4.46 release was #{plain[1].inspect}" if plain && plain[1] != "4.46"

    filer = regexp.match("SeaweedFS Filer 30GB 4.45")
    failures << "SeaweedFS Filer 30GB 4.45 did not match" if filer.nil?
    failures << "SeaweedFS Filer release was #{filer[1].inspect}" if filer && filer[1] != "4.45"

    failures << "nginx Server header matched" if regexp.match?("nginx/1.27.0")
    failures << "custom server matched" if regexp.match?("MyCustomServer")
    failures << "SeaweedFS without a release matched" if regexp.match?("SeaweedFS server")
    failures << "SeaweedFS with only a size matched" if regexp.match?("SeaweedFS 30GB")
  end
end

if title_match
  title_regexp = title_match[:regexp]
  failures << "no title regexp" if title_regexp.nil?

  if title_regexp
    failures << "genuine Filer title did not match" if title_regexp.match("<title>SeaweedFS Filer 30GB 4.45 abc</title>").nil?
    failures << "generic storage title matched" if title_regexp.match?("<title>Storage dashboard</title>")
    failures << "body mention matched" if title_regexp.match?("<body>SeaweedFS is mentioned in a blog post.</body>")
  end

  title_version = title_match[:version]
  failures << "no title version regexp" if title_version.nil?
  if title_version
    extracted = title_version.match("<title>SeaweedFS Filer 30GB 4.45 abc</title>")
    failures << "Filer title release was not extracted" if extracted.nil?
    failures << "Filer title release was #{extracted[1].inspect}" if extracted && extracted[1] != "4.45"
    failures << "generic storage title extracted a release" if title_version.match?("<title>Storage dashboard</title>")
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
