# Sandbox.new.eval("print 'foo'; 2+4")
#
#
load 'sandbox.rb'


data = { 'numbers' => [1, 2, 3] }

puts "[test.rb] creating sandbox"
sandbox = Sandbox.new
puts "[test.rb] sandbox created"

result = sandbox.eval('data["numbers"].sum', data:).value

puts result
