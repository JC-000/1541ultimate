--------------------------------------------------------------------------------
-- tb_iec_hold_enable -- the hold of the IEC processor is switched by a register.
--
-- iec_processor_io only passes c64_stopped to the processor while the firmware
-- has set bit 0 of register 4 ("hold enable"; default 0, cleared by reset). It
-- is meant to be set only around a read or write of the memory of a running
-- machine. These benches run the whole iec_processor_io (processor, FIFOs,
-- instruction RAM, register file) with the program loaded over the I/O bus the
-- way the firmware does it, and look at what happens while c64_stopped is high:
--
--   0  waiting for a timeout:   enable off: no effect; enable on: later by the hold
--   1  ATN falls during a hold: the interrupt is taken, at the end of the hold
--   2  POP with data arriving during the hold: the byte stays in the FIFO until
--      the hold has ended
--   3  waiting for a bus level that comes and goes within the hold: not seen
--   6  waiting for a bus level that appears during the hold and stays: acted on
--      after the hold
--   4  the real microcode (iec_code.iec): master mode entered with the C64
--      stopped (UltiCopy from the freezer menu). With the enable off it starts
--      at once; with the enable on it waits for the hold to end
--   5  the enable bit is read back as written, and a reset clears it
--
-- In every bench with the enable on, no output of the processor may change
-- while the hold lasts.
--
-- Run (needs -frelaxed for the shared variable in the RAM model):
--   ghdl -a --std=02 -frelaxed <io_bus_pkg, distributed_stack (altera), pseudo_dpram_8x32,
--        pseudo_dpram_8x32-model, sync_fifo, srl_fifo, srl_fifo-generic,
--        iec_processor, iec_processor_io, iec_code_rom_pkg, tb_iec_hold_enable>.vhd
--   ghdl -e --std=02 -frelaxed tb_iec_hold_enable
--   ghdl -r --std=02 -frelaxed tb_iec_hold_enable
--------------------------------------------------------------------------------
library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;

package iec_hold_enable_tb_pkg is
    constant c_unset : time := -1 ns;
    type t_times is array(0 to 3) of time;
    type t_res is record
        srq_f    : t_times;   -- the first falls of SRQ out
        clk_f    : t_times;
        atn_f    : t_times;
        viol     : integer;   -- output changes while held
        en_before, en_after, en_reset : std_logic;  -- register 4 read back
        st_mid, st_after : std_logic;                -- down FIFO "empty" bit
    end record;
    constant c_res_init : t_res := (
        (others => c_unset), (others => c_unset), (others => c_unset), 0,
        'U', 'U', 'U', 'U', 'U' );
    type t_res_vec is array(natural range <>) of t_res;
end package;

library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;
use work.io_bus_pkg.all;
use work.iec_code_rom_pkg.all;
use work.iec_hold_enable_tb_pkg.all;

entity hold_bench is
generic (
    g_prog       : integer;
    g_en         : boolean;
    g_hold_start : time := -1 ns;   -- -1: no hold
    g_hold_len   : time := 0 ns;    -- 0: until the end
    g_stim       : time := -1 ns;   -- when the bench acts (bus level, ATN, FIFO byte, commands)
    g_reset_at   : time := -1 ns );
port (
    clock : in  std_logic;
    reset : in  std_logic;
    tick  : in  std_logic;
    res   : out t_res );
end entity;

architecture tb of hold_bench is
    type t_words is array(natural range <>) of std_logic_vector(31 downto 0);

    function ins(inv : std_logic; sel : integer; opc : integer; oper : integer; low8 : integer)
        return std_logic_vector is
        variable v : std_logic_vector(31 downto 0) := (others => '0');
    begin
        v(29)           := inv;
        v(28 downto 24) := std_logic_vector(to_unsigned(sel, 5));
        v(23 downto 20) := std_logic_vector(to_unsigned(opc, 4));
        v(19 downto 8)  := std_logic_vector(to_unsigned(oper, 12));
        v(7 downto 0)   := std_logic_vector(to_unsigned(low8, 8));
        return v;
    end function;

    constant c_zero : integer := 30;
    constant c_one  : integer := 31;
    constant c_bus  : integer := 25;  -- (inputs and mask) = value
    constant c_pop  : integer := 1;
    constant c_copy : integer := 5;
    constant c_if   : integer := 8;
    constant c_wait : integer := 12;
    constant c_rst  : integer := 13;
    constant c_srq  : integer := 19;  -- out_vector bit of SRQ

    function small(p : integer) return t_words is
        variable w : t_words(0 to 7) := (others => (others => '0'));
    begin
        w(0) := ins('0', c_zero, c_rst, 0, 0);                    -- IRQ enable on
        case p is
        when 0 | 5 =>
            w(1) := ins('0', c_zero, c_wait, 30, 0);              -- wait 30 ticks
            w(2) := ins('0', c_zero, c_copy, 0, c_srq);           -- SRQ low
            w(3) := ins('0', c_one,  c_if,   3, 0);               -- loop
        when 1 =>                                                 -- address 1 is the ATN vector
            w(1) := ins('0', c_zero, c_copy, 0, c_srq);           -- SRQ low
            w(2) := ins('0', c_zero, c_wait, 20, 0);
            w(3) := ins('0', c_one,  c_copy, 0, c_srq);           -- SRQ high
            w(4) := ins('0', c_zero, c_wait, 4000, 0);
            w(5) := ins('0', c_one,  c_if,   4, 0);
        when 2 =>
            w(1) := ins('0', c_zero, c_pop,  0, 0);               -- POP, wait for data
            w(2) := ins('0', c_zero, c_copy, 0, c_srq);
            w(3) := ins('0', c_one,  c_if,   3, 0);
        when others =>                                            -- 3, 6: wait for CLK in = 0
            w(1) := ins('0', c_bus,  c_wait, 4000, 16#10#);
            w(2) := ins('0', c_zero, c_copy, 0, c_srq);
            w(3) := ins('0', c_one,  c_if,   3, 0);
        end case;
        return w;
    end function;

    signal req      : t_io_req := c_io_req_init;
    signal resp     : t_io_resp;
    signal reset_i  : std_logic;
    signal hold     : std_logic := '0';
    signal clk_o, data_o, atn_o, srq_o : std_logic;
    signal clk_i, atn_i : std_logic;
    signal clk_ext  : std_logic := '1';
    signal atn_ext  : std_logic := '1';
    signal res_i    : t_res := c_res_init;
    signal reset_p  : std_logic := '0';
begin
    reset_i <= reset or reset_p;

    mut: entity work.iec_processor_io
    port map (
        clock => clock, reset => reset_i, tick => tick, hold => hold,
        req => req, resp => resp, irq => open,
        clk_o => clk_o, clk_i => clk_i, data_o => data_o, data_i => data_o,
        atn_o => atn_o, atn_i => atn_i, srq_o => srq_o, srq_i => '1' );

    clk_i <= clk_o and clk_ext;
    atn_i <= atn_o and atn_ext;

    -- c64_stopped
    process
    begin
        if g_hold_start >= 0 ns then
            wait for g_hold_start;
            hold <= '1';
            if g_hold_len > 0 ns then
                wait for g_hold_len;
                hold <= '0';
            end if;
        end if;
        wait;
    end process;

    -- the firmware
    process
        procedure wr(a : integer; d : integer) is
        begin
            wait until rising_edge(clock);
            req.write   <= '1';
            req.address <= to_unsigned(a, 24);
            req.data    <= std_logic_vector(to_unsigned(d, 8));
            wait until rising_edge(clock);
            req <= c_io_req_init;
            wait until rising_edge(clock);
        end procedure;
        procedure rd(a : integer; v : out std_logic_vector(7 downto 0)) is
        begin
            wait until rising_edge(clock);
            req.read    <= '1';
            req.address <= to_unsigned(a, 24);
            wait until rising_edge(clock);
            req <= c_io_req_init;
            wait until rising_edge(clock);
            v := resp.data;
        end procedure;
        variable v : std_logic_vector(7 downto 0);
        variable w : t_words(0 to 7);
        procedure load_word(i : integer; x : std_logic_vector(31 downto 0)) is
        begin
            for b in 0 to 3 loop
                wr(16#800# + 4 * i + b, to_integer(unsigned(x(8 * b + 7 downto 8 * b))));
            end loop;
        end procedure;
        procedure at(t : time) is
        begin
            if now < t then
                wait for t - now;
            end if;
        end procedure;
    begin
        wait until reset = '0';
        wait for 100 ns;
        rd(16#4#, v);  res_i.en_before <= v(0);
        if g_prog = 4 then
            for i in 0 to c_iec_code_words - 1 loop load_word(i, c_iec_code(i)); end loop;
        else
            w := small(g_prog);
            for i in 0 to 7 loop load_word(i, w(i)); end loop;
        end if;
        if g_en then wr(16#4#, 1); end if;
        rd(16#4#, v);  res_i.en_after <= v(0);
        wr(16#3#, 1);                                  -- run the processor
        wr(16#D#, 0);                                  -- release the down FIFO (it is flushed by the reset)

        case g_prog is
        when 1 =>
            at(g_stim); atn_ext <= '0';                -- ATN falls
        when 2 =>
            at(g_stim); wr(16#8#, 16#55#);             -- a byte for the processor
            at(g_stim + 10 us); rd(16#1#, v);  res_i.st_mid <= v(0);
            at(g_stim + 80 us); rd(16#1#, v);  res_i.st_after <= v(0);
        when 3 =>
            at(g_stim); clk_ext <= '0';                -- CLK is pulled low for 10 us only
            wait for 10 us; clk_ext <= '1';
        when 6 =>
            at(g_stim); clk_ext <= '0';                -- CLK is pulled low and stays low
        when 4 =>
            at(g_stim);                                -- master_send_cmd(): GO_MASTER, LISTEN 8, 6F, ATN_TO_TX
            wr(16#9#, 16#1D#); wr(16#8#, 16#28#); wr(16#8#, 16#6F#); wr(16#9#, 16#1C#);
        when 5 =>
            at(g_reset_at + 5 us); rd(16#4#, v);  res_i.en_reset <= v(0);
        when others => null;
        end case;
        wait;
    end process;

    -- a system reset in the middle of bench 5
    process
    begin
        if g_reset_at >= 0 ns then
            wait for g_reset_at;
            reset_p <= '1';
            wait for 100 ns;
            reset_p <= '0';
        end if;
        wait;
    end process;

    -- record the falls of the outputs and any change while held
    process(clk_o, data_o, atn_o, srq_o)
        variable ns, nc, na : integer := 0;
        variable r : t_res;
    begin
        r := res_i;
        if srq_o'event and srq_o = '0' and ns < 4 then r.srq_f(ns) := now; ns := ns + 1; end if;
        if clk_o'event and clk_o = '0' and nc < 4 then r.clk_f(nc) := now; nc := nc + 1; end if;
        if atn_o'event and atn_o = '0' and na < 4 then r.atn_f(na) := now; na := na + 1; end if;
        if hold = '1' and g_en and now > 1 us then
            r.viol := r.viol + 1;
        end if;
        res_i.srq_f <= r.srq_f; res_i.clk_f <= r.clk_f; res_i.atn_f <= r.atn_f; res_i.viol <= r.viol;
    end process;

    res <= res_i;
end architecture;

library ieee;
use ieee.std_logic_1164.all;
use work.iec_hold_enable_tb_pkg.all;

entity tb_iec_hold_enable is
end entity;

architecture tb of tb_iec_hold_enable is
    signal clock : std_logic := '0';
    signal reset : std_logic := '1';
    signal tick  : std_logic := '0';
    signal done  : boolean := false;
    constant c_len : time := 40 us;   -- whole ticks

    signal ref0, off0, on0 : t_res;
    signal ref1, off1, on1 : t_res;
    signal ref2, off2, on2 : t_res;
    signal ref3, off3, on3 : t_res;
    signal ref6, off6, on6 : t_res;
    signal ref4, off4, on4h, on4f : t_res;
    signal p5 : t_res;
begin
    clock <= not clock after 10 ns when not done;
    reset <= '0' after 200 ns;

    process(clock)
        variable c : integer range 0 to 49 := 0;
    begin
        if rising_edge(clock) then
            tick <= '0';
            if c = 49 then c := 0; tick <= '1'; else c := c + 1; end if;
        end if;
    end process;

    -- hold starts 1 ns after a clock edge
    b_ref0: entity work.hold_bench generic map (0, false)                                                          port map (clock, reset, tick, ref0);
    b_off0: entity work.hold_bench generic map (0, false, 15 us + 1 ns, c_len)                                      port map (clock, reset, tick, off0);
    b_on0 : entity work.hold_bench generic map (0, true,  15 us + 1 ns, c_len)                                      port map (clock, reset, tick, on0);

    b_ref1: entity work.hold_bench generic map (1, false, -1 ns, 0 ns, 50 us)                                       port map (clock, reset, tick, ref1);
    b_off1: entity work.hold_bench generic map (1, false, 45 us + 1 ns, c_len, 50 us)                               port map (clock, reset, tick, off1);
    b_on1 : entity work.hold_bench generic map (1, true,  45 us + 1 ns, c_len, 50 us)                               port map (clock, reset, tick, on1);

    b_ref2: entity work.hold_bench generic map (2, false, -1 ns, 0 ns, 50 us)                                       port map (clock, reset, tick, ref2);
    b_off2: entity work.hold_bench generic map (2, false, 45 us + 1 ns, c_len, 50 us)                               port map (clock, reset, tick, off2);
    b_on2 : entity work.hold_bench generic map (2, true,  45 us + 1 ns, c_len, 50 us)                               port map (clock, reset, tick, on2);

    b_ref3: entity work.hold_bench generic map (3, false, -1 ns, 0 ns, 50 us)                                       port map (clock, reset, tick, ref3);
    b_off3: entity work.hold_bench generic map (3, false, 45 us + 1 ns, c_len, 50 us)                               port map (clock, reset, tick, off3);
    b_on3 : entity work.hold_bench generic map (3, true,  45 us + 1 ns, c_len, 50 us)                               port map (clock, reset, tick, on3);

    b_ref6: entity work.hold_bench generic map (6, false, -1 ns, 0 ns, 50 us)                                       port map (clock, reset, tick, ref6);
    b_off6: entity work.hold_bench generic map (6, false, 45 us + 1 ns, c_len, 50 us)                               port map (clock, reset, tick, off6);
    b_on6 : entity work.hold_bench generic map (6, true,  45 us + 1 ns, c_len, 50 us)                               port map (clock, reset, tick, on6);

    -- the freezer menu opens at 150 us, the user starts UltiCopy at 200 us
    b_ref4 : entity work.hold_bench generic map (4, false, -1 ns, 0 ns, 200 us)                                     port map (clock, reset, tick, ref4);
    b_off4 : entity work.hold_bench generic map (4, false, 150 us + 1 ns, 0 ns, 200 us)                             port map (clock, reset, tick, off4);
    b_on4h : entity work.hold_bench generic map (4, true,  150 us + 1 ns, 250 us, 200 us)                           port map (clock, reset, tick, on4h);
    b_on4f : entity work.hold_bench generic map (4, true,  150 us + 1 ns, 0 ns, 200 us)                             port map (clock, reset, tick, on4f);

    b_p5   : entity work.hold_bench generic map (5, true, -1 ns, 0 ns, -1 ns, 40 us)                                port map (clock, reset, tick, p5);

    check: process
        variable fails : integer := 0;
        procedure chk(ok : boolean; msg : string) is
        begin
            if not ok then
                fails := fails + 1;
                report "FAIL: " & msg severity error;
            end if;
        end procedure;
    begin
        wait for 1 ms;

        -- 0: a wait with a timeout
        chk(ref0.srq_f(0) /= c_unset, "0: reference did not run");
        chk(ref0.en_before = '0', "0: hold enable is not 0 after reset");
        chk(off0.srq_f(0) = ref0.srq_f(0), "0: hold moved the processor with the enable off");
        chk(on0.srq_f(0) = ref0.srq_f(0) + c_len, "0: hold did not delay the processor by its length with the enable on");
        chk(on0.en_after = '1' and off0.en_after = '0', "0: register 4 does not read back what was written");
        chk(on0.viol = 0, "0: output changed while held");

        -- 1: ATN falls during the hold
        chk(ref1.srq_f(1) > 50 us and ref1.srq_f(1) < 51 us, "1: reference did not take the ATN interrupt at once");
        chk(off1.srq_f(1) = ref1.srq_f(1), "1: enable off, but the ATN interrupt moved");
        chk(on1.srq_f(1) >= 85 us and on1.srq_f(1) < 85 us + 300 ns, "1: ATN edge during the hold was not taken at its end");
        chk(on1.viol = 0, "1: output changed while held");

        -- 2: POP, the byte arrives during the hold
        chk(ref2.srq_f(0) > 50 us and ref2.srq_f(0) < 51 us, "2: reference did not pop at once");
        chk(off2.srq_f(0) = ref2.srq_f(0), "2: enable off, but the POP moved");
        chk(on2.srq_f(0) >= 85 us and on2.srq_f(0) < 85 us + 300 ns, "2: POP was not done at the end of the hold");
        chk(ref2.st_mid = '1' and on2.st_mid = '0', "2: byte was taken from the FIFO during the hold");
        chk(on2.st_after = '1', "2: byte not taken after the hold");
        chk(on2.viol = 0, "2: output changed while held");

        -- 3: a bus level that comes and goes within the hold is not seen, one that
        --    is still there at its end is
        chk(ref3.srq_f(0) > 50 us and ref3.srq_f(0) < 51 us, "3: reference did not see the bus pulse at once");
        chk(off3.srq_f(0) = ref3.srq_f(0), "3: enable off, but the wait moved");
        chk(on3.srq_f(0) = c_unset, "3: bus wait was answered during the hold");
        chk(on3.viol = 0, "3: output changed while held");
        chk(ref6.srq_f(0) > 50 us and ref6.srq_f(0) < 51 us, "6: reference did not see the bus level at once");
        chk(off6.srq_f(0) = ref6.srq_f(0), "6: enable off, but the wait moved");
        chk(on6.srq_f(0) >= 85 us and on6.srq_f(0) < 85 us + 300 ns, "6: bus level was not acted on at the end of the hold");
        chk(on6.viol = 0, "6: output changed while held");

        -- 4: master mode from the real microcode, C64 stopped
        chk(ref4.atn_f(0) > 200 us and ref4.atn_f(0) < 210 us, "4: reference did not enter master mode");
        chk(off4.atn_f(0) = ref4.atn_f(0), "4: C64 stopped with the enable off: master mode was not entered at once");
        chk(on4h.atn_f(0) >= 400 us and on4h.atn_f(0) < 410 us, "4: enable on: master mode not entered at the end of the hold");
        chk(on4f.atn_f(0) = c_unset, "4: enable on: processor was not held");
        chk(on4h.viol = 0 and on4f.viol = 0, "4: output changed while held");

        -- 5: reset clears the enable
        chk(p5.en_after = '1' and p5.en_reset = '0', "5: reset did not clear the hold enable");

        report "events: ref0 " & time'image(ref0.srq_f(0)) & ", on0 " & time'image(on0.srq_f(0)) &
               "; ATN irq ref1 " & time'image(ref1.srq_f(1)) & ", on1 " & time'image(on1.srq_f(1)) &
               "; master ATN ref4 " & time'image(ref4.atn_f(0)) & ", off4 " & time'image(off4.atn_f(0)) &
               ", on4h " & time'image(on4h.atn_f(0));
        assert fails = 0 report integer'image(fails) & " check(s) failed" severity failure;
        report "PASS: hold enable gates the hold; master entry works with the C64 stopped";
        done <= true;
        wait;
    end process;
end architecture;
