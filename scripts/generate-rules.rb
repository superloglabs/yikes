#!/usr/bin/ruby
# Turns rules.yaml into Sources/YikesCore/RulesJSON.swift, so the app and the extension carry the
# rules without a YAML parser. Run after every change to rules.yaml; a test checks they match.
#
#   scripts/generate-rules.rb          write the Swift file
#   scripts/generate-rules.rb --print  print the JSON (used by the test)
require "yaml"
require "json"

root = File.expand_path("..", __dir__)
rules = YAML.safe_load(File.read(File.join(root, "rules.yaml")), aliases: false)
json = JSON.pretty_generate(rules)

if ARGV.include?("--print")
  puts json
  exit
end

File.write(File.join(root, "Sources/YikesCore/RulesJSON.swift"), <<~SWIFT)
  // Generated from rules.yaml by scripts/generate-rules.rb. Don't edit.
  // swiftlint:disable all

  let rulesJSON = #"""
  #{json}
  """#
SWIFT
puts "Wrote Sources/YikesCore/RulesJSON.swift"
