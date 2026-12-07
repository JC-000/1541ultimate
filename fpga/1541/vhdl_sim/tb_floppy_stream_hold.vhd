--------------------------------------------------------------------------------
-- tb_floppy_stream_hold -- the disk stops turning with the drive.
--
-- When the Ultimate stops the C64 the emulated drive stops too (drive_stop):
-- its CPU, its VIAs and its 16 MHz tick. The disk has to stop with it. If the
-- bit clock of floppy_stream keeps running while the rest is stopped, the
-- bits that pass under the head during the stop are lost when reading.
--
-- The drive reads 20 bytes of a pattern from the memory model, switches to
-- writing and writes 20 more (a counter), and reads 20 again (the bit clock
-- must not have moved while it was writing). That is done once without a hold
-- (the reference) and 60 times with three holds each (two while reading, one
-- while writing), started at a different moment each time so that they fall
-- on every phase of the bit clock. As in the drives (c1541_drive and the
-- others), the 16 MHz tick is gated with the same signal that is given to
-- floppy_stream as drive_stop.
--
-- Expected: the 20 bytes read are the same 20 bytes, bit for bit, the 20 bytes
-- written are the same bytes at the same addresses, and every event comes
-- later by the length of each hold that began before it. An event that is
-- only a few clocks behind the start of a hold can be on either side of it
-- (the last registers of the pipeline still finish), so the time of such an
-- event is allowed to be either.
--
-- Run:
--   ghdl -a --std=02 sigma_delta_dac/vhdl_source/noise_generator.vhd
--        floppy_stream.vhd tb_floppy_stream_hold.vhd
--   ghdl -e --std=02 tb_floppy_stream_hold
--   ghdl -r --std=02 tb_floppy_stream_hold
--------------------------------------------------------------------------------
library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;

package floppy_hold_tb_pkg is
    constant c_bytes : integer := 20;
    type t_byte_vec is array(0 to c_bytes-1) of std_logic_vector(7 downto 0);
    type t_time_vec is array(0 to c_bytes-1) of time;
    type t_log is record
        rd_data  : t_byte_vec;
        rd_time  : t_time_vec;
        rd_n     : integer;
        wr_addr  : t_byte_vec;
        wr_data  : t_byte_vec;
        wr_time  : t_time_vec;
        wr_n     : integer;
        rd2_data : t_byte_vec;   -- bytes read after the write
        rd2_time : t_time_vec;
        rd2_n    : integer;
        adv_n    : integer;  -- do_advance pulses seen (write start-up skips)
    end record;
    type t_log_vec is array(natural range <>) of t_log;
    constant c_log_init : t_log := (
        rd_data => (others => (others => '0')), rd_time => (others => 0 ns), rd_n => 0,
        wr_addr => (others => (others => '0')), wr_data => (others => (others => '0')),
        wr_time => (others => 0 ns), wr_n => 0,
        rd2_data => (others => (others => '0')), rd2_time => (others => 0 ns), rd2_n => 0,
        adv_n => 0 );
end package;

library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;
use work.floppy_hold_tb_pkg.all;

entity floppy_hold_dut is
generic (
    g_s1 : time := -1 ns;   -- start of the holds (-1 = no hold)
    g_s2 : time := -1 ns;
    g_s3 : time := -1 ns;
    g_l1 : time := 3 us;    -- lengths, whole numbers of 16 MHz ticks (60 ns)
    g_l2 : time := 12300 ns;
    g_l3 : time := 7500 ns );
port (
    clock    : in  std_logic;
    reset    : in  std_logic;
    tick16   : in  std_logic;
    log      : out t_log );
end entity;

architecture tb of floppy_hold_dut is
    type t_mem is array(0 to 255) of std_logic_vector(7 downto 0);

    -- bytes without a run of five zeros (that would start the weak bit logic),
    -- with sync (all ones) in a few places
    function pattern return t_mem is
        variable m : t_mem;
        variable x : unsigned(7 downto 0) := X"A7";
    begin
        for i in m'range loop
            x := (x(6 downto 0) & (x(7) xor x(5) xor x(4) xor x(3))); -- LFSR
            m(i) := std_logic_vector(x or X"44");
            if i mod 13 < 2 then
                m(i) := X"FF";
            end if;
        end loop;
        return m;
    end function;

    signal mem        : t_mem := pattern;
    signal hold       : std_logic := '0';
    signal tick_i     : std_logic;
    signal mem_rdata  : std_logic_vector(7 downto 0) := pattern(0);
    signal mode       : std_logic := '1';
    signal do_read, do_write, do_advance : std_logic;
    signal byte_ready, byte_ready_d : std_logic := '1';
    signal read_data  : std_logic_vector(7 downto 0);
    signal write_data : std_logic_vector(7 downto 0) := X"00";
    signal log_i      : t_log := c_log_init;
begin
    tick_i <= tick16 and not hold;

    mut: entity work.floppy_stream
    port map (
        clock           => clock,
        reset           => reset,
        tick_16MHz      => tick_i,
        drive_stop      => hold,
        mem_rdata       => mem_rdata,
        do_read         => do_read,
        do_write        => do_write,
        do_advance      => do_advance,
        floppy_inserted => '1',
        stepper_en      => '0',
        motor_on        => '1',
        mode            => mode,
        write_prot_n    => '1',
        step            => "00",
        byte_ready      => byte_ready,
        rate_ctrl       => "00",
        bit_time        => to_unsigned(399, 10),
        read_data       => read_data );

    -- the holds
    process
    begin
        if g_s1 >= 0 ns then
            wait for g_s1;
            hold <= '1'; wait for g_l1; hold <= '0';
            wait for g_s2 - g_s1 - g_l1;
            hold <= '1'; wait for g_l2; hold <= '0';
            wait for g_s3 - g_s2 - g_l2;
            hold <= '1'; wait for g_l3; hold <= '0';
        end if;
        wait;
    end process;

    -- memory model (the part of floppy_mem the stream sees), the CPU's byte
    -- latch, and the mode switch after the last byte read
    process(clock)
        variable addr : integer := 1;
        variable wr   : integer := 0;
    begin
        if rising_edge(clock) then
            byte_ready_d <= byte_ready;

            if do_write = '1' then
                if log_i.wr_n < c_bytes then
                    log_i.wr_addr(log_i.wr_n) <= std_logic_vector(to_unsigned(addr, 8));
                    log_i.wr_data(log_i.wr_n) <= write_data;
                    log_i.wr_time(log_i.wr_n) <= now;
                end if;
                log_i.wr_n <= log_i.wr_n + 1;
                mem(addr mod 256) <= write_data;
                if log_i.wr_n = c_bytes - 1 then
                    mode <= '1';                         -- back to reading
                end if;
                write_data <= std_logic_vector(unsigned(write_data) + 1);
                addr := addr + 1;
            elsif do_read = '1' then
                mem_rdata <= mem(addr mod 256);
                addr := addr + 1;
            elsif do_advance = '1' then
                log_i.adv_n <= log_i.adv_n + 1;
                addr := addr + 1;
            end if;

            -- the drive CPU takes the byte when byte_ready falls
            if byte_ready_d = '1' and byte_ready = '0' and mode = '1' then
                if log_i.wr_n < c_bytes then             -- first read phase
                    if log_i.rd_n < c_bytes then
                        log_i.rd_data(log_i.rd_n) <= read_data;
                        log_i.rd_time(log_i.rd_n) <= now;
                    end if;
                    log_i.rd_n <= log_i.rd_n + 1;
                    if log_i.rd_n = c_bytes then
                        mode <= '0';
                    end if;
                else                                      -- read phase after the write
                    if log_i.rd2_n < c_bytes then
                        log_i.rd2_data(log_i.rd2_n) <= read_data;
                        log_i.rd2_time(log_i.rd2_n) <= now;
                    end if;
                    log_i.rd2_n <= log_i.rd2_n + 1;
                end if;
            end if;
        end if;
    end process;

    log <= log_i;
end architecture;

library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;
use work.floppy_hold_tb_pkg.all;

entity tb_floppy_stream_hold is
end entity;

architecture tb of tb_floppy_stream_hold is
    constant c_runs   : integer := 60;
    constant c_l1     : time := 3 us;
    constant c_l2     : time := 12300 ns;
    constant c_l3     : time := 7500 ns;
    constant c_window : time := 400 ns; -- see header: events this close to a hold start may go either way

    signal clock      : std_logic := '0';
    signal reset      : std_logic := '1';
    signal tick16     : std_logic := '0';
    signal done       : boolean := false;
    signal ref_log    : t_log;
    signal logs       : t_log_vec(0 to c_runs-1);

    -- 86 clocks further each run: with a 200 clock bit time this visits 100
    -- different phases of the bit clock; 1 ns after a clock edge
    function s1(k : integer) return time is
    begin
        return 5 us + (k * 86) * 20 ns + 1 ns;
    end function;
    function s2(k : integer) return time is
    begin
        return s1(k) + c_l1 + 150 us + (k * 13) * 20 ns;
    end function;
    function s3(k : integer) return time is
    begin
        return 820 us + (k * 111) * 20 ns + 1 ns;
    end function;

    -- may an event that is at time e without holds be at time t with them?
    -- A hold that starts well before the event shifts it, one that starts at
    -- or after it does not, one that starts just before may go either way.
    function allowed(t, e : time; k : integer) return boolean is
        type t_hs is array(0 to 2) of time;
        variable st  : t_hs;
        variable ln  : t_hs;
        variable cur : time;
        variable ok  : boolean := false;
        variable must, may : boolean;
    begin
        st := (s1(k), s2(k), s3(k));
        ln := (c_l1, c_l2, c_l3);
        for combo in 0 to 7 loop
            cur := e;
            must := false;
            may  := true;
            for i in 0 to 2 loop
                if (combo / (2 ** i)) mod 2 = 1 then
                    if st(i) >= cur then       -- shifting an event the hold starts after
                        may := false;
                    end if;
                    cur := cur + ln(i);
                else
                    if st(i) < cur - c_window then -- not shifting an event well after the start
                        may := false;
                    end if;
                end if;
            end loop;
            if may and cur = t then
                ok := true;
            end if;
        end loop;
        return ok;
    end function;
begin
    clock <= not clock after 10 ns when not done;
    reset <= '0' after 400 ns;

    -- 16 MHz tick: one clock in three (60 ns), free running
    process(clock)
        variable c : integer range 0 to 2 := 0;
    begin
        if rising_edge(clock) then
            tick16 <= '0';
            if c = 2 then
                c := 0;
                tick16 <= '1';
            else
                c := c + 1;
            end if;
        end if;
    end process;

    i_ref: entity work.floppy_hold_dut
    port map ( clock => clock, reset => reset, tick16 => tick16, log => ref_log );

    g_runs: for k in 0 to c_runs-1 generate
        i_held: entity work.floppy_hold_dut
        generic map ( g_s1 => s1(k), g_s2 => s2(k), g_s3 => s3(k),
                      g_l1 => c_l1, g_l2 => c_l2, g_l3 => c_l3 )
        port map ( clock => clock, reset => reset, tick16 => tick16, log => logs(k) );
    end generate;

    check: process
        variable fails   : integer := 0;
        variable shifted : integer := 0;
    begin
        wait for 3000 us;

        assert ref_log.rd_n >= c_bytes and ref_log.wr_n >= c_bytes and ref_log.rd2_n >= c_bytes
            report "reference did not finish: " & integer'image(ref_log.rd_n) & " bytes read, "
                   & integer'image(ref_log.wr_n) & " written" severity failure;

        for k in 0 to c_runs-1 loop
            -- (the simulation ends at a fixed time, so a held run has done less
            -- by then; what counts is that it got through the first 20 of each)
            if logs(k).rd_n < c_bytes or logs(k).wr_n < c_bytes or logs(k).rd2_n < c_bytes or
               logs(k).adv_n /= ref_log.adv_n then
                fails := fails + 1;
                report "run " & integer'image(k) & ": did not finish (read " &
                       integer'image(logs(k).rd_n) & ", written " & integer'image(logs(k).wr_n) &
                       ", read again " & integer'image(logs(k).rd2_n) &
                       ", advanced " & integer'image(logs(k).adv_n) & "/" & integer'image(ref_log.adv_n) & ")"
                       severity error;
            end if;
            for i in 0 to c_bytes-1 loop
                if logs(k).rd_data(i) /= ref_log.rd_data(i) then
                    fails := fails + 1;
                    report "run " & integer'image(k) & ": byte " & integer'image(i) & " read differs" severity error;
                end if;
                if logs(k).wr_addr(i) /= ref_log.wr_addr(i) or logs(k).wr_data(i) /= ref_log.wr_data(i) then
                    fails := fails + 1;
                    report "run " & integer'image(k) & ": write " & integer'image(i) & " differs" severity error;
                end if;
                if not allowed(logs(k).rd_time(i), ref_log.rd_time(i), k) then
                    fails := fails + 1;
                    report "run " & integer'image(k) & ": read " & integer'image(i) & " at " &
                           time'image(logs(k).rd_time(i)) & ", reference " & time'image(ref_log.rd_time(i))
                           severity error;
                end if;
                if logs(k).rd2_data(i) /= ref_log.rd2_data(i) then
                    fails := fails + 1;
                    report "run " & integer'image(k) & ": byte " & integer'image(i) &
                           " read after the write differs" severity error;
                end if;
                if not allowed(logs(k).rd2_time(i), ref_log.rd2_time(i), k) then
                    fails := fails + 1;
                    report "run " & integer'image(k) & ": read " & integer'image(i) & " after the write at " &
                           time'image(logs(k).rd2_time(i)) & ", reference " & time'image(ref_log.rd2_time(i))
                           severity error;
                end if;
                if not allowed(logs(k).wr_time(i), ref_log.wr_time(i), k) then
                    fails := fails + 1;
                    report "run " & integer'image(k) & ": write " & integer'image(i) & " at " &
                           time'image(logs(k).wr_time(i)) & ", reference " & time'image(ref_log.wr_time(i))
                           severity error;
                end if;
                if logs(k).rd_time(i) /= ref_log.rd_time(i) then
                    shifted := shifted + 1;
                end if;
                if logs(k).wr_time(i) /= ref_log.wr_time(i) then
                    shifted := shifted + 1;
                end if;
            end loop;
        end loop;

        assert shifted > 0 report "no event was ever shifted, the holds had no effect" severity error;
        if shifted = 0 then fails := fails + 1; end if;

        report "reference: first bytes read " & integer'image(to_integer(unsigned(ref_log.rd_data(0)))) & ", " &
               integer'image(to_integer(unsigned(ref_log.rd_data(1)))) & ", " &
               integer'image(to_integer(unsigned(ref_log.rd_data(2)))) &
               "; events shifted by a hold: " & integer'image(shifted) & " of " & integer'image(2 * c_bytes * c_runs);
        assert fails = 0 report integer'image(fails) & " check(s) failed" severity failure;
        report "PASS: the disk stops with the drive, no bit is lost or repeated";
        done <= true;
        wait;
    end process;
end architecture;
