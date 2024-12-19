#!/bin/bash
#
# script to extract certificates from PCAPs
#
# Copyright (C) 2024 Miroslav Rovis, <https://www.CroatiaFidelis.hr/>
# released under BSD license, see LICENSE, or assume general BSD license,
#

function ask() {
    echo -n "$@" '[y/n] ' ; read ans
    case "$ans" in
        y*|Y*) return 0 ;;
        *) return 1 ;;
    esac
}

function cat_ls_file () {
    if [ -e "$1" ]; then
        cat $1
        ls -l $1
        echo "(cat/ls -l $1)"
        #read NOP
    else
        echo "$1 non extant"; echo 
    fi
}

. shark2use

function show_help {
  echo "tshark-certs.sh - extract certificates from a PCAP for a host/domain"
  echo "Usage: ${0##*/} -r <PCAP file> -k <tls.keylog_file> -i <ip.addr>"
  echo ""
  echo -e "    -r \$PCAP_FILE the capture file which you want"
  echo -e "    \tto extract certifices from"
  echo -e "    -k the filename with the secrets, defaults"
  echo -e "    \tto wherever \$SSLKEYLOGFILE points to"
  echo -e "    -i give the ip.addr for which you want to extract"
  echo -e "    \tserver certificates from pertaining tls.handshakes"
}

if [ $# -eq 0 ]; then
    show_help
    exit 0
fi

# Reset in case getopts has been used previously in the shell.
OPTIND=1
KEYLOGFILE=""

while getopts "hr:k:i:" opt;
do
    case "$opt" in
    h|\?)
        show_help
        exit 0
        ;;
    r)  PCAP_FILE=$OPTARG
        #echo "gives: -r $PCAP_FILE (\$PCAP_FILE); since \$OPTARG: $OPTARG"
        ;;
    k)  KEYLOGFILE=$OPTARG
        #echo "gives: -k $KEYLOGFILE (\$KEYLOGFILE); since \$OPTARG: $OPTARG"
        ;;
    i)  ip=$OPTARG
        #echo "gives: -i $ip (\$ip); since \$OPTARG: $OPTARG"
        ;;
    esac
done

if [ "$KEYLOGFILE" == "" ]; then
    KEYLOGFILE=$SSLKEYLOGFILE
fi
echo \$KEYLOGFILE: $KEYLOGFILE

ext=${PCAP_FILE##*.}
dump=${PCAP_FILE%*.pcap}

$TSHARK -otls.keylog_file:$KEYLOGFILE -q -r $dump.$ext -Y "ip.addr==$ip" -T fields \
    -e 'frame.number' -e 'tls.handshake.certificate_length' \
    | grep '[[:print:]]' | grep ',' \
    | sed "s/\([0-9]\{1,9\}\)[[:space:]]\{1,9\}\([0-9,]\{1,29\}\)/$ip: Frame: \1\t\2/"
echo "The above are the IP, the frame number and the chain of certificates lengths."
echo "Next, we will create the list of frame numbers at which to extract the certs."
read NOP
if [ -e "${dump}_${ip}_frames.txt" ] && [ -s "${dump}_${ip}_frames.txt" ]; then
    cp -iav ${dump}_${ip}_frames.txt ${dump}_${ip}_frames.txt.prev
fi
$TSHARK -otls.keylog_file:$KEYLOGFILE -q -r $dump.$ext -Y "ip.addr==$ip" -T fields \
    -e 'frame.number' -e 'tls.handshake.certificate_length' \
    | grep '[[:print:]]' | grep ',' \
    | sed "s/\([0-9]\{1,9\}\)[[:space:]]\{1,9\}\([0-9,]\{1,29\}\)/\1/" \
	> ${dump}_${ip}_frames.txt
if [ ! -s "${dump}_${ip}_frames.txt" ]; then
    ls -l ${dump}_${ip}_frames.txt
     rm -v ${dump}_${ip}_frames.txt
    echo "Apparently no certs for $ip in $dump.$ext. Exiting."
    exit 0
fi
if ( diff ${dump}_${ip}_frames.txt.prev ${dump}_${ip}_frames.txt ); then
    mv -v ${dump}_${ip}_frames.txt.prev ${dump}_${ip}_frames.txt
fi
cat_ls_file ${dump}_${ip}_frames.txt
> ${dump}_${ip}_frames_certs_list.txt
for fr in $(<${dump}_${ip}_frames.txt); do
    #echo -n "$fr ";
    if [ -e "${dump}_${ip}_${fr}_certs.bin" ] && [ -s "${dump}_${ip}_${fr}_certs.bin" ]; then
        ls -l ${dump}_${ip}_${fr}_certs.bin
        echo "${dump}_${ip}_${fr}_certs.bin " >> ${dump}_${ip}_frames_certs_list.txt
    else
        echo -e "${dump}_${ip}_${fr}_certs.bin\n\t\tdoes not exist"
    fi
done
if [ -e "${dump}_${ip}_frames_certs_list.txt" ]; then
    cont=$(<${dump}_${ip}_frames_certs_list.txt)
else
    cont=""
fi
if [ "X${cont}" != "X" ]; then
    for cert_multi in $(<${dump}_${ip}_frames_certs_list.txt); do
        #echo $cert_multi
        #echo $cert_multi |sed 's/\.bin//'|sed 's/certs/cert/'
        cert=$(echo $cert_multi |sed 's/\.bin//'|sed 's/certs/cert/')
        echo \$cert: $cert
        ls -l $cert_multi
        if [ -e "$cert.bin" -a "$cert-p1.bin" ]; then
            ls -l $cert.bin $cert-p?.bin
        else
            echo -e "\t\t\t $cert.bin and \n\t\t\t$cert-pN.bin non extant"
        fi
    done
fi
if [ -e "${dump}_${ip}_frames_certs_list.txt" ]; then rm ${dump}_${ip}_frames_certs_list.txt; fi
read NOP
if [ -e "${dump}_${ip}_certs_do.txt" -a -s "${dump}_${ip}_certs_do.txt" ]; then
    cat_ls_file ${dump}_${ip}_certs_do.txt
    echo "Pls. take note which certs files previously differed and needed to be worked!"
else
    echo -e "\t\t\t ${dump}_${ip}_certs_do.txt non extant"
fi
read NOP
if [ "X${cont}" != "X" ]; then
    echo "Do the above listed cert files again?"
    echo "(choice is only all or nothing)"
    ask "'n' will exit the script"
    if [ "$?" == 0 ]; then
        export DO_CERT_FILES=y
    else
        echo "Keeping and not doing again the above listed cert files."
        exit 0
    fi
else
    # in case a single one $fr to work in a PCAP
    export DO_CERT_FILES=y
fi
echo \$DO_CERT_FILES: $DO_CERT_FILES
read NOP
echo "We will now form queries by frame number to extract certs."
read NOP
if [ "$DO_CERT_FILES" == "y" ]; then
    for fr in $(<${dump}_${ip}_frames.txt); do
        echo $fr;
        $TSHARK -otls.keylog_file:$KEYLOGFILE -q -r $dump.$ext -Y \
            "ip.addr==$ip&&frame.number==$fr" -T fields \
            -e 'tls.handshake.certificate' \
            | xxd -r -p > ${dump}_${ip}_${fr}_certs.bin
        ls -l ${dump}_${ip}_${fr}_certs.bin
        echo ${dump}_${ip}_${fr}_certs.bin >> ${dump}_${ip}_fr_certs.txt
    done
fi
echo "We have these to (possibly) extract single certs from:"
cat_ls_file  ${dump}_${ip}_fr_certs.txt
read NOP
echo "We'll only extract single certs if they don't differ from previous listed frame certs."
if [ -e "${dump}_${ip}_certs_do.txt" ] && [ -s "${dump}_${ip}_certs_do.txt" ]; then
    ls -l ${dump}_${ip}_certs_do.txt
    ask "Not keep but do again?"
    if [ "$?" == 0 ]; then
        > ${dump}_${ip}_certs_do.txt
    fi
fi
if [ ! -e "${dump}_${ip}_certs_do.txt" ] || [ ! -s "${dump}_${ip}_certs_do.txt" ]; then
    prev=""
    for i in $(<${dump}_${ip}_fr_certs.txt); do
        echo \$prev: $prev
        echo \$i: $i
        #read NOP
        if [ -n "$prev" ] && [ "X${prev}" != "X" ]; then
            if ( diff -q $prev $i ); then
                echo "cert file: $i same as $prev"
            #read NOP
            else
                echo $i >> ${dump}_${ip}_certs_do.txt
            #read NOP
            fi
        else
            echo "the first of the list"
            echo $i >> ${dump}_${ip}_certs_do.txt
            read NOP
        fi
        prev=$i
        #read NOP
    done  
fi
echo "So the certs to analyze is/are only:"
cat_ls_file ${dump}_${ip}_certs_do.txt
ls -l $(<${dump}_${ip}_certs_do.txt)
read NOP
for certs in $(<${dump}_${ip}_certs_do.txt); do
    ls -l $certs
    certs_len=$(ls -l --time-style=posix-long-iso $certs|awk '{print $5}')
    echo \$certs_len: $certs_len
    read NOP
    fr=$(echo $certs | sed "s/${dump}_${ip}_\([0-9]\{1,9\}\)_certs.bin/\1/")
    check_length=$($TSHARK -otls.keylog_file:$KEYLOGFILE -q -r $dump.$ext -Y \
        "ip.addr==$ip&&frame.number==$fr" -T fields \
        -e 'tls.handshake.certificate_length' | sed 's/,/+/g')
    certs_len_calced=$(echo $check_length|bc)
    echo \$certs_len_calced: $certs_len_calced
    if [ "$certs_len" == "$certs_len_calced" ]; then
        echo "PASS"
    else
        echo "Error: lengths do not match!"
        read NOP_permament
    fi
    read NOP
    $TSHARK -otls.keylog_file:$KEYLOGFILE -q -r $dump.$ext -Y \
        "ip.addr==$ip&&frame.number==$fr" -T fields \
       -e 'tls.handshake.certificate_length' | sed 's/,/ /g'
    certs_len_ar=$( $TSHARK -otls.keylog_file:$KEYLOGFILE -q -r $dump.$ext -Y \
        "ip.addr==$ip&&frame.number==$fr" -T fields \
        -e 'tls.handshake.certificate_length' | sed 's/,/ /g' )
    echo \${certs_len_ar[@]}: ${certs_len_ar[@]}
    #    | grep '[[:print:]]' | grep ',' \
    #    | sed "s/\([0-9]\{1,9\}\)[[:space:]]\{1,9\}\([0-9,]\{1,29\}\)/$ip: Frame: \1\t\2/"
    #for len in ${certs_len_ar[@]}; do
    #    echo \$len: $len
    #done
    echo \$ip: $ip
    echo \$fr: $fr
    read NOP
    prev="0"; NUM=1;
    for len in ${certs_len_ar[@]}; do
        if [ -n "$prev" ] && [ ! -z "$prev" ] && [ "$prev" != "0" ]; then
                prev_p=$(echo $prev+1|bc)
                echo \$prev_p: $prev_p
            echo "tail -c+$prev_p $certs | head -c$len > ${dump}_${ip}_${fr}_cert-p${NUM}.bin"
            read NOP
            tail -c+$prev_p $certs | head -c$len > ${dump}_${ip}_${fr}_cert-p${NUM}.bin
            ls -l ${dump}_${ip}_${fr}_cert-p${NUM}.bin
            let NUM+=1
        else
            echo "(the very first)"
            head -c$len $certs > ${dump}_${ip}_${fr}_cert.bin
            ls -l ${dump}_${ip}_${fr}_cert.bin
        fi
        prev=$(echo $prev+$len|bc)
        echo \$prev: $prev
        echo \$len: $len
    done

done
