--------------------------------------------------------------------------------
-- tb_iec_processor_hold -- the IEC processor stops with the C64.
--
-- While the Ultimate reads C64 memory it stops the 6510 (c64_stopped). The IEC
-- processor has to stop with it: its waits are measured in 1 MHz ticks, and a
-- halt that it does not follow is time the C64 never sees, so the C64 loses
-- the handshake with a software IEC drive or printer.
--
-- A small program is run on the processor: waits of a few ticks, a nested
-- subroutine call (to show the return stack is pushed and popped once), and
-- a PUSHD (to show that exactly one byte reaches the up FIFO). It runs once
-- without any hold (the reference) and then many times with two holds of four
-- ticks each, started at a different moment each time, so the holds land in
-- every state of the processor: in a wait, in each of the three clocks of an
-- instruction, and while the processor is idle.
--
-- Expected: every bus edge comes later than in the reference by the length of
-- each hold that started before that edge, and not otherwise; the up FIFO
-- sees one put, at the same shifted time. With IRQ enable off (master mode,
-- where the Ultimate drives the bus itself) the hold is ignored and the
-- edges are exactly the reference edges.
--
-- Run (GHDL needs the Altera variant of the stack, the Xilinx one wants unisim):
--   ghdl -a --std=02 altera/distributed_stack.vhd iec_processor.vhd tb_iec_processor_hold.vhd
--   ghdl -e --std=02 tb_iec_processor_hold
--   ghdl -r --std=02 tb_iec_processor_hold
--------------------------------------------------------------------------------
library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;

package iec_hold_tb_pkg is
    constant c_unset : time := -1 ns;
    type t_edges is array(0 to 4) of time;
    -- 0: CLK falls, 1: ATN falls, 2: DATA falls, 3: CLK rises, 4: first put
    type t_edges_vec is array(natural range <>) of t_edges;
    type t_int_vec is array(natural range <>) of integer;
end package;

library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;
use work.iec_hold_tb_pkg.all;

-- One processor with its program, and the hold generator and edge recorder.
entity iec_hold_dut is
generic (
    g_master   : boolean;
    g_hold1    : time := -1 ns;  -- start of the first hold (-1 = never)
    g_hold2    : time := -1 ns;  -- start of the second hold
    g_hold_len : time := 4 us ); -- four ticks
port (
    clock      : in  std_logic;
    reset      : in  std_logic;
    tick       : in  std_logic;
    edges      : out t_edges;
    put_count  : out integer );
end entity;

architecture tb of iec_hold_dut is
    type t_rom is array(natural range <>) of std_logic_vector(29 downto 0);

    function ins(inv : std_logic; sel : integer; opc : integer; oper : integer; low8 : integer)
        return std_logic_vector is
        variable v : std_logic_vector(29 downto 0);
    begin
        v(29)           := inv;
        v(28 downto 24) := std_logic_vector(to_unsigned(sel, 5));
        v(23 downto 20) := std_logic_vector(to_unsigned(opc, 4));
        v(19 downto 8)  := std_logic_vector(to_unsigned(oper, 12));
        v(7 downto 0)   := std_logic_vector(to_unsigned(low8, 8));
        return v;
    end function;

    constant c_zero : integer := 30; -- input_vector(30) is constant 0
    constant c_one  : integer := 31; -- input_vector(31) is constant 1

    constant c_load  : integer := 0;
    constant c_pushd : integer := 3;
    constant c_copy  : integer := 5;
    constant c_ret   : integer := 7;
    constant c_if    : integer := 8;
    constant c_wait  : integer := 12;
    constant c_rst_st: integer := 13;

    constant c_sub_opc : integer := 4;  -- c_opc_sub in iec_processor

    function first_instr(master : boolean) return std_logic_vector is
    begin
        if master then
            return ins('0', c_zero, c_load,   0, 0);   -- leaves IRQ enable off
        else
            return ins('0', c_zero, c_rst_st, 0, 0);   -- IRQ enable on (status = 01)
        end if;
    end function;

    function program(master : boolean) return t_rom is
        variable r : t_rom(0 to 511) := (others => (others => '0'));
    begin
        r(0 to 13) := (
         0 => first_instr(master),
         1 => ins('0', c_zero, c_wait, 3, 0),             -- wait 3 ticks
         2 => ins('0', c_zero, c_copy, 0, 16),            -- CLK low
         3 => ins('0', c_zero, c_wait, 5, 0),             -- wait 5 ticks
         4 => ins('0', c_zero, c_sub_opc, 10, 0),         -- call A
         5 => ins('0', c_zero, c_copy, 0, 17),            -- DATA low
         6 => ins('0', c_zero, c_wait, 5, 0),             -- wait 5 ticks
         7 => ins('0', c_one,  c_copy, 0, 16),            -- CLK high
         8 => ins('0', c_zero, c_pushd, 0, 0),            -- one byte to the up FIFO
         9 => ins('0', c_one,  c_if,   9, 0),             -- loop here
        10 => ins('0', c_zero, c_sub_opc, 12, 0),         -- A: call B (nested)
        11 => ins('0', c_zero, c_ret,   0, 0),
        12 => ins('0', c_zero, c_copy,  0, 18),           -- B: ATN low
        13 => ins('0', c_zero, c_ret,   0, 0));
        return r;
    end function;

    constant rom : t_rom(0 to 511) := program(g_master);

    signal hold        : std_logic := '0';
    signal instr_addr  : unsigned(8 downto 0);
    signal instr_en    : std_logic;
    signal instr_data  : std_logic_vector(29 downto 0);
    signal up_put      : std_logic;
    signal clk_o, data_o, atn_o, srq_o : std_logic;
    signal edges_i     : t_edges := (others => c_unset);
begin
    i_proc: entity work.iec_processor
    port map (
        clock           => clock,
        reset           => reset,
        tick            => tick,
        hold            => hold,
        instr_addr      => instr_addr,
        instr_en        => instr_en,
        instr_data      => instr_data,
        up_fifo_full    => '0',
        up_fifo_afull   => '0',
        up_fifo_put     => up_put,
        up_fifo_din     => open,
        down_fifo_empty => '1',
        down_fifo_get   => open,
        down_fifo_flush => open,
        down_fifo_release => '0',
        down_fifo_dout  => (others => '0'),
        irq_event       => open,
        clk_o           => clk_o,
        clk_i           => '1',
        data_o          => data_o,
        data_i          => '1',
        atn_o           => atn_o,
        atn_i           => '1',
        srq_o           => srq_o,
        srq_i           => '1' );

    -- instruction memory: registered read, holds its output when not enabled
    process(clock)
    begin
        if rising_edge(clock) then
            if instr_en = '1' then
                instr_data <= rom(to_integer(instr_addr));
            end if;
        end if;
    end process;

    -- the two holds
    process
    begin
        if g_hold1 >= 0 ns then
            wait for g_hold1;
            hold <= '1';
            wait for g_hold_len;
            hold <= '0';
            if g_hold2 >= 0 ns then
                wait for g_hold2 - g_hold1 - g_hold_len;
                hold <= '1';
                wait for g_hold_len;
                hold <= '0';
            end if;
        end if;
        wait;
    end process;

    -- record the first occurrence of each event
    process(clk_o, atn_o, data_o)
    begin
        if clk_o'event and clk_o = '0' and edges_i(0) = c_unset then
            edges_i(0) <= now;
        end if;
        if atn_o'event and atn_o = '0' and edges_i(1) = c_unset then
            edges_i(1) <= now;
        end if;
        if data_o'event and data_o = '0' and edges_i(2) = c_unset then
            edges_i(2) <= now;
        end if;
        if clk_o'event and clk_o = '1' and edges_i(0) /= c_unset and edges_i(3) = c_unset then
            edges_i(3) <= now;
        end if;
    end process;

    process(clock)
        variable n : integer := 0;
    begin
        if rising_edge(clock) then
            if up_put = '1' then
                n := n + 1; -- counts clocks, so a put that stays high counts twice
            end if;
            put_count <= n;
        end if;
    end process;

    process(up_put)
    begin
        if up_put'event and up_put = '1' and edges_i(4) = c_unset then
            edges_i(4) <= now;
        end if;
    end process;

    edges <= edges_i;
end architecture;

library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;
use work.iec_hold_tb_pkg.all;

entity tb_iec_processor_hold is
end entity;

architecture tb of tb_iec_processor_hold is
    constant c_runs   : integer := 160;
    constant c_len    : time := 4 us;
    signal clock      : std_logic := '0';
    signal reset      : std_logic := '1';
    signal tick       : std_logic := '0';
    signal done       : boolean := false;

    signal ref_edges  : t_edges;
    signal ref_puts   : integer;
    signal m_ref_edges: t_edges;
    signal m_ref_puts : integer;
    signal edges      : t_edges_vec(0 to c_runs-1);
    signal puts       : t_int_vec(0 to c_runs-1);
    signal m_edges    : t_edges_vec(0 to c_runs-1);
    signal m_puts     : t_int_vec(0 to c_runs-1);

    -- hold start for run k: 7 clocks further each time, 1 ns after a clock edge
    function start1(k : integer) return time is
    begin
        return (k * 7) * 20 ns + 1 ns;
    end function;

    function start2(k : integer) return time is
    begin
        return start1(k) + c_len + (37 + (k mod 5) * 3) * 20 ns;
    end function;

    -- where an event that happens at time e in the reference lands, given the
    -- two holds: each hold that starts before the (already shifted) event
    -- delays it by its length
    function expected(e : time; k : integer) return time is
        variable r : time := e;
    begin
        if e = c_unset then
            return e;
        end if;
        if start1(k) < r then
            r := r + c_len;
        end if;
        if start2(k) < r then
            r := r + c_len;
        end if;
        return r;
    end function;
begin
    clock <= not clock after 10 ns when not done;  -- 50 MHz, rising edges at 10, 30, ... ns
    reset <= '0' after 100 ns;

    -- 1 MHz tick, one clock wide, free running
    process(clock)
        variable c : integer range 0 to 49 := 0;
    begin
        if rising_edge(clock) then
            tick <= '0';
            if c = 49 then
                c := 0;
                tick <= '1';
            else
                c := c + 1;
            end if;
        end if;
    end process;

    i_ref: entity work.iec_hold_dut
    generic map ( g_master => false )
    port map ( clock => clock, reset => reset, tick => tick, edges => ref_edges, put_count => ref_puts );

    i_m_ref: entity work.iec_hold_dut
    generic map ( g_master => true )
    port map ( clock => clock, reset => reset, tick => tick, edges => m_ref_edges, put_count => m_ref_puts );

    g_runs: for k in 0 to c_runs-1 generate
        i_held: entity work.iec_hold_dut
        generic map ( g_master => false, g_hold1 => start1(k), g_hold2 => start2(k), g_hold_len => c_len )
        port map ( clock => clock, reset => reset, tick => tick, edges => edges(k), put_count => puts(k) );

        i_master: entity work.iec_hold_dut
        generic map ( g_master => true, g_hold1 => start1(k), g_hold2 => start2(k), g_hold_len => c_len )
        port map ( clock => clock, reset => reset, tick => tick, edges => m_edges(k), put_count => m_puts(k) );
    end generate;

    check: process
        variable fails   : integer := 0;
        variable shifted : integer := 0;
        variable partial : integer := 0;
    begin
        wait for 100 us;

        -- the reference must have run the whole program
        for i in 0 to 4 loop
            assert ref_edges(i) /= c_unset and m_ref_edges(i) /= c_unset
                report "reference run did not reach event " & integer'image(i) severity failure;
        end loop;
        assert ref_puts = 1 and m_ref_puts = 1
            report "reference: expected exactly one put, got " & integer'image(ref_puts) severity failure;
        assert ref_edges = m_ref_edges
            report "reference and master reference differ (programs are not equivalent)" severity failure;

        for k in 0 to c_runs-1 loop
            -- held run: every event shifted by the holds that began before it
            for i in 0 to 4 loop
                if edges(k)(i) /= expected(ref_edges(i), k) then
                    fails := fails + 1;
                    report "run " & integer'image(k) & " event " & integer'image(i) &
                           ": got " & time'image(edges(k)(i)) &
                           " expected " & time'image(expected(ref_edges(i), k))
                           severity error;
                end if;
                if edges(k)(i) /= ref_edges(i) then
                    shifted := shifted + 1;
                end if;
            end loop;
            if puts(k) /= 1 then
                fails := fails + 1;
                report "run " & integer'image(k) & ": " & integer'image(puts(k)) & " puts, expected 1" severity error;
            end if;
            -- master mode: the hold must be ignored
            for i in 0 to 4 loop
                if m_edges(k)(i) /= m_ref_edges(i) then
                    fails := fails + 1;
                    report "master run " & integer'image(k) & " event " & integer'image(i) &
                           ": got " & time'image(m_edges(k)(i)) &
                           " expected (unshifted) " & time'image(m_ref_edges(i)) severity error;
                end if;
            end loop;
            if m_puts(k) /= 1 then
                fails := fails + 1;
                report "master run " & integer'image(k) & ": " & integer'image(m_puts(k)) & " puts" severity error;
            end if;
        end loop;

        -- not a vacuous pass: the holds must have moved something
        assert shifted > 0 report "no event was ever shifted, the holds had no effect" severity error;
        if shifted = 0 then fails := fails + 1; end if;

        report "events shifted by a hold: " & integer'image(shifted) & " of " & integer'image(5 * c_runs);
        assert fails = 0 report integer'image(fails) & " check(s) failed" severity failure;
        report "PASS: IEC processor holds with the C64, master mode does not";
        done <= true; -- stops the clock, which ends the simulation
        wait;
    end process;
end architecture;
