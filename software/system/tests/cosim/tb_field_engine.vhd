--------------------------------------------------------------------------------
-- Entity: tb_field_engine
-- Description: Replays on field_engine.vhd a script of register accesses that
--              was recorded from the host model (field_engine_cosim_gen.c), and
--              checks every value read and the duration of command batches.
--
--              Script lines: <kind> <byte offset> <value>, all hexadecimal.
--                0  write
--                1  read, value is expected
--                2  status read ending a batch of commands, value is expected
--                3  expected number of busy cycles of the batch just ended
--------------------------------------------------------------------------------
library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;

library std;
    use std.textio.all;

library work;
    use work.core_pkg.all;

entity tb_field_engine is
    generic (
        g_word          : positive := 32;
        g_stride_bits   : natural  := 4;
        g_script        : string   := "script.txt" );
end entity;

architecture test of tb_field_engine is
    signal clock    : std_logic := '0';
    signal reset    : std_logic := '1';
    signal req      : t_dmem_req;
    signal resp     : t_dmem_resp;
    signal done     : boolean := false;
    signal cycle    : natural := 0;
begin
    clock <= not clock after 5 ns when not done else '0';
    reset <= '1', '0' after 52 ns;
    cycle <= cycle + 1 when rising_edge(clock);

    i_fe: entity work.field_engine
    generic map (
        g_word        => g_word,
        g_stride_bits => g_stride_bits )
    port map (
        clock         => clock,
        reset         => reset,
        req           => req,
        resp          => resp );

    process
        file script         : text open read_mode is g_script;
        variable l          : line;
        variable kind       : std_logic_vector(3 downto 0);
        variable adr        : std_logic_vector(31 downto 0);
        variable val        : std_logic_vector(31 downto 0);
        variable errors     : natural := 0;
        variable reads      : natural := 0;
        variable batches    : natural := 0;
        variable first      : integer := -1;
        variable busy       : integer := 0;
        variable offset     : integer := 0;
        variable have_off   : boolean := false;
        variable commands   : boolean := false;

        procedure access_bus(we : std_logic; a, d : std_logic_vector(31 downto 0)) is
        begin
            while resp.ena_i /= '1' loop
                wait until rising_edge(clock);
                wait for 1 ns;
            end loop;
            req.adr_o <= a;
            req.dat_o <= d;
            req.we_o  <= we;
            req.ena_o <= '1';
            wait until rising_edge(clock); -- accepted here
            if we = '1' and a(14 downto 13) = "10" and a(3 downto 2) = "00" and first < 0 then
                first := cycle;
            end if;
            wait for 1 ns;
            req.ena_o <= '0';
        end procedure;
    begin
        req <= (dat_o => X"00000000", adr_o => X"00000000", sel_o => X"F", we_o => '0', ena_o => '0');
        wait until reset = '0';
        wait until rising_edge(clock);
        wait for 1 ns;

        while not endfile(script) loop
            readline(script, l);
            hread(l, kind);
            hread(l, adr);
            hread(l, val);
            case kind is
            when X"0" =>
                access_bus('1', adr, val);
            when X"1" | X"2" =>
                access_bus('0', adr, X"00000000");
                while resp.ena_i /= '1' loop
                    wait until rising_edge(clock);
                    wait for 1 ns;
                end loop;
                reads := reads + 1;
                if resp.dat_i /= val then
                    errors := errors + 1;
                    assert errors > 10
                        report "read " & to_hstring(adr) & ": expected " & to_hstring(val) & ", got " & to_hstring(resp.dat_i)
                        severity error;
                end if;
                if kind = X"2" then
                    busy := cycle - first;
                    first := -1;
                end if;
            when X"3" =>
                -- The difference between measured and expected is the fixed cost of
                -- entering and leaving the engine, the same for every batch.
                batches := batches + 1;
                if not have_off then
                    offset := busy - to_integer(unsigned(val));
                    have_off := true;
                elsif busy - to_integer(unsigned(val)) /= offset then
                    errors := errors + 1;
                    assert errors > 10
                        report "batch " & integer'image(batches) & ": " & integer'image(busy) & " cycles, expected "
                               & integer'image(to_integer(unsigned(val)) + offset)
                        severity error;
                end if;
            when others =>
                report "bad script" severity failure;
            end case;
        end loop;

        report "tb_field_engine: " & integer'image(reads) & " reads, " & integer'image(batches)
               & " batches, fixed offset " & integer'image(offset) & " cycles, " & integer'image(errors) & " errors";
        assert errors = 0 and reads > 0 severity failure;
        done <= true;
        wait;
    end process;
end architecture;
