// libdlz: a function no image defines, bound lazily through the flat namespace; only a call to it may stop the program.
int dl_nowhere(void);
int dlz_call(int call) { return call ? dl_nowhere() : 7; }
