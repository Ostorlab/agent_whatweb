# Behavioral check for the Xiu plugin's v1 management API usage document.
#
# Usage: ruby plugin_xiu_check.rb <plugins directory>
# Exits 1 if a real Xiu usage document does not match or a lookalike matches.

load File.join(File.dirname(__FILE__), "whatweb_plugin_stub.rb")

REAL_014 = <<~TEXT
  Usage of xiu http api:
                  ./api/query_whole_streams(get) query whole streams' information or top streams' information.
                  ./api/query_stream(post) query stream information by identifier and uuid.
                  ./api/kick_off_client(post) kick off client by publish/subscribe id.
TEXT

REAL_013 = <<~TEXT
  Usage of xiu http api:
                  ./api/query_whole_streams(get) query whole streams' information or top streams' information.
                  ./api/query_stream(post) query stream information by identifier and uuid.
                  ./api/kick_off_client(post) kick off client by publish/subscribe id.
TEXT

MISSING_KICK = <<~TEXT
  Usage of xiu http api:
                  ./api/query_whole_streams(get) query whole streams' information.
                  ./api/query_stream(post) query stream information by identifier and uuid.
TEXT
OTHER_HEADING = <<~TEXT
  Usage of another media server api:
                  ./api/query_whole_streams(get) query whole streams' information.
                  ./api/query_stream(post) query stream information.
                  ./api/kick_off_client(post) kick off client.
TEXT
V2_HEALTH = '{"status":"ok"}'
V2_STREAMS = '{"stats":{"active_streams":0,"active_subscribers":0},"streams":[]}'
GENERIC = '<html><head><title>Xiu documentation</title></head><body>media server</body></html>'

plugins_directory = ARGV[0]
load File.join(plugins_directory, "xiu.rb")
plugin = Plugin.plugins.last

def match_for(plugin, page)
  plugin.matches.find do |match|
    next false if match[:url]

    hit = false
    hit ||= page.match?(match[:regexp]) if match[:regexp].is_a?(Regexp)
    hit ||= page.match?(match[:version]) if match[:version].is_a?(Regexp)
    hit ||= page.include?(match[:text]) if match[:text].is_a?(String)
    hit
  end
end

def page_matched?(plugin, page)
  !match_for(plugin, page).nil?
end

failures = []
failures << "0.14.0 usage document did not match" unless page_matched?(plugin, REAL_014)
failures << "0.13.0 usage document did not match" unless page_matched?(plugin, REAL_013)
failures << "usage document without the kick route matched" if page_matched?(plugin, MISSING_KICK)
failures << "other server heading matched" if page_matched?(plugin, OTHER_HEADING)
failures << "v2 health document matched" if page_matched?(plugin, V2_HEALTH)
failures << "v2 stream document matched" if page_matched?(plugin, V2_STREAMS)
failures << "generic HTML matched" if page_matched?(plugin, GENERIC)

begin
  Plugin.new.instance_eval { websit "https://example.test" }
  failures << "misspelled DSL attribute was accepted"
rescue NoMethodError
  # expected: the stand-in rejects an unknown DSL attribute
end

puts failures
exit(failures.empty? ? 0 : 1)
