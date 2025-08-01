open X509

let p256 = Dsa_curves.register "p256" Dsa_curves.OIDs.secp256r1 (module Mirage_crypto_ec.P256.Dsa)
let p384 = Dsa_curves.register "p384" Dsa_curves.OIDs.secp384r1 (module Mirage_crypto_ec.P384.Dsa)
let p521 = Dsa_curves.register "p521" Dsa_curves.OIDs.secp521r1 (module Mirage_crypto_ec.P521.Dsa)

module Time = struct

  let time ~n f a =
    let t1 = Sys.time () in
    for _ = 1 to n do ignore (f a) done ;
    let t2 = Sys.time () in
    (t2 -. t1)

  let warmup () =
    let x = ref 0 in
    let rec go start =
      if Sys.time () -. start < 1. then begin
        for i = 0 to 10000 do x := !x + i done ;
        go start
      end in
    go (Sys.time ())

end

let burn_period = 2.0

let sizes = [16; 64; 256; 1024; 8192]
(* let sizes = [16] *)

let burn f n =
  let buf = Mirage_crypto_rng.generate n in
  let (t1, i1) =
    let rec loop it =
      let t = Time.time ~n:it f buf in
      if t > 0.2 then (t, it) else loop (it * 10) in
    loop 10 in
  let iters = int_of_float (float i1 *. burn_period /. t1) in
  let time  = Time.time ~n:iters f buf in
  (iters, time, float (n * iters) /. time)

let mb = 1024. *. 1024.

let throughput title f =
  Printf.printf "\n* [%s]\n%!" title ;
  sizes |> List.iter @@ fun size ->
    Gc.full_major () ;
    let (iters, time, bw) = burn f size in
    Printf.printf "    % 5d:  %04f MB/s  (%d iters in %.03f s)\n%!"
      size (bw /. mb) iters time

let throughput_into ?(add = 0) title f =
  Printf.printf "\n* [%s]\n%!" title ;
  sizes |> List.iter @@ fun size ->
    Gc.full_major () ;
    let dst = Bytes.create (size + add) in
    let (iters, time, bw) = burn (f dst) size in
    Printf.printf "    % 5d:  %04f MB/s  (%d iters in %.03f s)\n%!"
      size (bw /. mb) iters time

let count_period = 10.

let count f n =
  ignore (f n);
  let i1 = 5 in
  let t1 = Time.time ~n:i1 f n in
  let iters = int_of_float (float i1 *. count_period /. t1) in
  let time  = Time.time ~n:iters f n in
  (iters, time)

let count title f to_str args =
  Printf.printf "\n* [%s]\n%!" title ;
  args |> List.iter @@ fun arg ->
  Gc.full_major () ;
  let iters, time = count f arg in
  Printf.printf "    %s:  %.03f ops per second (%d iters in %.03f)\n%!"
    (to_str arg) (float iters /. time) iters time

let msg_str = String.make 100 '\xAA'

let msg_str_32 = String.sub msg_str 0 32
let msg_str_48 = String.sub msg_str 0 48
let msg_str_64 = String.sub msg_str 0 64

let ecdsa_p256 =
  Result.get_ok
    (Private_key.of_octets
       "\x08\x9f\x4f\xfc\xcc\xf9\xba\x13\xfe\xdd\x09\x42\xef\x08\xcf\x2d\x90\x9f\x32\xe2\x93\x4a\xb5\xc9\x3b\x6c\x99\xbe\x5a\x9f\xf5\x27"
       (`ECDSA p256))

let ecdsa_p256_sig () = Private_key.sign `SHA256 ecdsa_p256 (`Digest msg_str_32) |> Result.get_ok

let ecdsa_p384 =
  Result.get_ok
    (Private_key.of_octets
       "\xf5\xc0\xc9\xfb\x95\x17\x86\x41\xaf\x76\xf3\x83\x1f\x41\xe2\xd3\x7c\xfa\xaf\xff\xc7\xe6\x01\x72\xcf\xb0\x89\xfe\x60\x4b\x56\xa6\x1c\x7c\x31\xa6\x90\x4b\x3b\x5d\x08\x20\x7a\x4b\x81\xe2\x5e\xa5"
       (`ECDSA p384))

let ecdsa_p384_sig () = Private_key.sign `SHA384 ecdsa_p384 (`Digest msg_str_48) |> Result.get_ok

let ecdsa_p521 =
  Result.get_ok
    (Private_key.of_octets
       "\x00\xb1\x8f\x60\xc0\x35\x2a\xd8\xe3\xef\x98\x2f\x1d\xdf\xcf\x6e\xec\x7f\xa6\xca\xf0\xe6\xf3\x68\x35\x4a\x8b\x02\xb2\xd8\xac\x1e\x05\x9e\x30\x98\x91\xe2\xbf\xa8\x57\x91\xa5\xe7\x1b\x40\xbd\xec\xbf\x90\x2b\xf2\x43\xdc\x3b\x00\x80\x49\x5c\xf4\xd9\x1c\x78\x72\x8b\xd5"
       (`ECDSA p521))

let ecdsa_p521_sig () = Private_key.sign `SHA512 ecdsa_p521 (`Digest msg_str_64) |> Result.get_ok

let ecdsas = [
  ("P256", `P256 (ecdsa_p256, ecdsa_p256_sig ()));
  ("P384", `P384 (ecdsa_p384, ecdsa_p384_sig ()));
  ("P521", `P521 (ecdsa_p521, ecdsa_p521_sig ()));
]

let bm name f = (name, fun () -> f name)

let benchmarks = [

  bm "ecdsa-generate" (fun name ->
      count name
        (fun (_, x) -> match x with
           | `P256 _ -> Private_key.generate (`ECDSA p256) |> ignore
           | `P384 _ -> Private_key.generate (`ECDSA p384) |> ignore
           | `P521 _ -> Private_key.generate (`ECDSA p521) |> ignore
        )
        fst ecdsas);

  bm "ecdsa-sign" (fun name ->
      count name (fun (_, x) -> match x with
          | `P256 (key, _) -> Private_key.sign `SHA256 key (`Digest msg_str_32)
          | `P384 (key, _) -> Private_key.sign `SHA384 key (`Digest msg_str_48)
          | `P521 (key, _) -> Private_key.sign `SHA512 key (`Digest msg_str_64)
        )
        fst ecdsas);

  bm "ecdsa-verify" (fun name ->
      count name (fun (_, x) -> match x with
          | `P256 (key, signature) -> Public_key.verify `SHA256 (Private_key.public key) ~signature (`Digest msg_str_32)
          | `P384 (key, signature) -> Public_key.verify `SHA384 (Private_key.public key) ~signature (`Digest msg_str_48)
          | `P521 (key, signature) -> Public_key.verify `SHA512 (Private_key.public key) ~signature (`Digest msg_str_64)
        ) fst ecdsas);

]

let help () =
  Printf.printf "available benchmarks:\n  ";
  List.iter (fun (n, _) -> Printf.printf "%s  " n) benchmarks ;
  Printf.printf "\n%!"

let runv fs =
  Time.warmup () ;
  List.iter (fun f -> f ()) fs


let () =
  let seed = "abcd" in
  let g = Mirage_crypto_rng.(create ~seed (module Fortuna)) in
  Mirage_crypto_rng.set_default_generator g;
  match Array.to_list Sys.argv with
  | _::(_::_ as args) -> begin
      try
        let fs =
          args |> List.map @@ fun n ->
            snd (benchmarks |> List.find @@ fun (n1, _) -> n = n1) in
        runv fs
      with Not_found -> help ()
    end
  | _ -> help ()
