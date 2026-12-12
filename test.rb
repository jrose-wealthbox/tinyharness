# Sandbox.new.eval("print 'foo'; 2+4")
#
#
load 'sandbox.rb'

def enter_to_continue
  print "Press Enter to continue..."
  $stdout.flush
  $stdin.gets
end

data = { 'numbers' => [1, 2, 3] }

puts "[test.rb] creating sandbox"
sandbox = Sandbox.new
puts "[test.rb] sandbox created"

result = sandbox.eval('data["numbers"].sum', data:).value

puts result

enter_to_continue
