# Behavioral check for the WuKongIM manager plugin markers.
#
# Usage: ruby plugin_wukongim_check.rb <plugins directory>
# Exits 1 if a genuine WuKongIM 401 does not match, or a lookalike matches.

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

  def name(value = nil)
    @name = value unless value.nil?
    @name
  end

  def matches(value = nil)
    @matches = value unless value.nil?
    @matches || []
  end

  def method_missing(*_args, &_block)
    nil
  end

  def respond_to_missing?(*_args)
    true
  end
end

plugins_directory = ARGV[0]
load File.join(plugins_directory, "wukongim.rb")
plugin = Plugin.plugins.last

def matches?(plugin, body, headers)
  plugin.matches.any? do |match|
    case match[:search]
    when "body"
      body.match?(match[:regexp])
    when /\Aheaders\[(.+)\]\z/
      header = headers[Regexp.last_match(1).downcase]
      !header.nil? && header.match?(match[:regexp])
    else
      false
    end
  end
end

real_body = '{"error":"Authorization header is required"}'
real_headers = {
  "access-control-allow-headers" => "Content-Type, Authorization, Content-Length, " \
                                    "Accept-Encoding, X-CSRF-Token, token, accept, " \
                                    "origin, Cache-Control, X-Requested-With, appid, " \
                                    "noncestr, sign, timestamp",
}
generic_body = '{"error":"unauthorized"}'
generic_headers = { "content-type" => "application/json" }
title_only = '<html><head><title>悟空IM</title></head><body></body></html>'

failures = []
failures << "real body did not match" unless matches?(plugin, real_body, {})
failures << "real header did not match" unless matches?(plugin, "", real_headers)
failures << "generic 401 matched" if matches?(plugin, generic_body, generic_headers)
failures << "title-only page matched" if matches?(plugin, title_only, {})
failures << "empty page matched" if matches?(plugin, "", {})

if failures.empty?
  puts "WuKongIM plugin markers OK"
else
  warn failures.join("\n")
  exit 1
end
