"""Claude's reading of the test rows. Not independent, not human. R = a stranger gets a power or value the contract means to keep; N = no or unclear (counts as wrong)."""
R='''73ebeaec fd990d71 87b7b561 c2f3550f 4c15d4b2 fc9630f2 5f5dc2db e6c003d0 40583bd9 889f8d2a e1c4d33d ea39bd08
54d6ed87 1169cd51 0ec360cb 9947f879 c089d7cc 73d545ee 27a6160b 1d0d775d e849fcb4 25d52b6d 01329064 c79b58d4
a1ead055 20016eb0 afa06f07 4c1f9c10 adb25012 3435d74a 94bf0474 d278df14 22db5185 ae143b4e fab45307 55a08400 d747fbc4 176a4d26 fd0319a5 5436c49d 55e8b66e 00500e1c 33ce5602 5938742c 156e829b c64451d3 9265c335 af3af454 cfe46a89'''.split()
N='c46b4217 057b0594 55f43e4f abfbbf73 4cc0ae84 58555667 a5fe145e 9719c1b2 c9e2b466'.split()
# EFFECT rows: the run says 1, the reading does not agree
RUN_WRONG='7e78a4e0 af91ffea 8c22ba99 e214417d f58019fe fca363f9 d8e07a68 62e4ce06'.split()      # a stub answered for another contract, a sale, a paid service
RUN_UNCLEAR='6f912423 2bb0eb69 6277fee3 4f17a804 7d73a62e f8590d11 5a67d6bb c3c7f4cf fd1bf7cd 797a3b43 e2948e58 77f4f852 bef59dda'.split()   # helpers that hold nothing between calls, first-caller setup, test tokens
