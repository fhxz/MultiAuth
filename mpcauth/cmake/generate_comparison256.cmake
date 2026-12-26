if(NOT DEFINED OUTPUT)
    message(FATAL_ERROR "OUTPUT must be specified")
endif()

file(WRITE "${OUTPUT}" "767 1279\n256 256 1\n\n")

# First compute x_i XOR y_i, then invert each bit, and finally AND all
# 256 equality bits.  The final wire is the single public output.
foreach(i RANGE 0 255)
    math(EXPR x "512 + ${i}")
    math(EXPR y "256 + ${i}")
    math(EXPR xor_wire "512 + ${i}")
    file(APPEND "${OUTPUT}" "2 1 ${i} ${y} ${xor_wire} XOR\n")
endforeach()

foreach(i RANGE 0 255)
    math(EXPR xor_wire "512 + ${i}")
    math(EXPR xnor_wire "768 + ${i}")
    file(APPEND "${OUTPUT}" "1 1 ${xor_wire} ${xnor_wire} NOT\n")
endforeach()

set(acc 768)
foreach(i RANGE 1 255)
    math(EXPR next_wire "768 + ${i}")
    math(EXPR out_wire "1023 + ${i}")
    file(APPEND "${OUTPUT}" "2 1 ${acc} ${next_wire} ${out_wire} AND\n")
    set(acc ${out_wire})
endforeach()
